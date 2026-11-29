// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Data channel protocol: multiplexed TCP proxy ↔ enclave communication.
//!
//! The data channel carries raw TCP bytes between the host-side TCP proxy
//! and the enclave's TLS stack. Each message is tagged with a `conn_id`
//! so the enclave can multiplex many TCP connections over a single SPSC
//! queue pair.
//!
//! # Wire format (inside SPSC queue messages)
//!
//! The SPSC queue already provides length-delimited framing (4-byte LE
//! length prefix per message). Within each queue message:
//!
//! ```text
//! [1 byte: msg_type] [4 bytes: conn_id (LE u32)] [payload ...]
//! ```
//!
//! # Message types
//!
//! ## host → enclave (`data_host_to_enc` queue)
//!
//! | Type | Value | Payload | Description |
//! |------|-------|---------|-------------|
//! | `TcpNew`   | 0x01 | UTF-8 peer address | New TCP connection accepted |
//! | `TcpData`  | 0x02 | raw bytes          | TCP segment(s) from client |
//! | `TcpClose` | 0x03 | (empty)            | Connection closed by peer  |
//! | `LocalControlNew` | 0x08 | UTF-8 local label | New Unix control connection |
//!
//! ## enclave → host (`data_enc_to_host` queue)
//!
//! | Type | Value | Payload | Description |
//! |------|-------|---------|-------------|
//! | `TcpData`    | 0x02 | raw bytes | TLS bytes to send to client            |
//! | `TcpClose`   | 0x03 | (empty)   | Enclave closing connection             |
//! | `DataReady`  | 0x04 | (empty)   | Data channel consumer ready — start accepting |
//! | `TcpConnect` | 0x05 | u64 request ID + UTF-8 IP:port | Request a non-blocking outbound dial |
//!
//! The host assigns the connection ID for a `TcpConnect`; its request must use
//! ID zero. Completion returns on the host → enclave queue:
//!
//! | Type | Value | Payload | Description |
//! |------|-------|---------|-------------|
//! | `TcpConnected`     | 0x06 | u64 request ID | Outbound socket connected |
//! | `TcpConnectFailed` | 0x07 | u64 request ID + u8 reason | Outbound socket failed |
//!
//! The optional upstream peer-link transport uses separate message types:
//! `PeerTcpConnect` (0x09, enclave-assigned outbound conn_id, UTF-8 endpoint),
//! `PeerTcpConnected` (0x0A, that conn_id, empty payload).
//! Peer connect failure is `TcpClose`. These
//! must never be interpreted as Honest's request-correlated connect messages.
//! `Tick` (0x0B, conn_id zero, empty payload) is a generic scheduling hint,
//! delivered even when the optional peer listener is disabled.
//! The host proxy keeps at most one published tick unread. A due hint waits
//! for its predecessor and for queue credit without entering the pending
//! transport FIFO.
//!
//! # Queue layout
//!
//! Two SPSC queue pairs are used:
//! - **RPC channel** (existing): enclave ↔ host RPC for KV, time, log,
//!   shutdown, and egress socket calls.
//! - **Data channel**: host TCP proxy ↔ enclave TLS engine, inbound and
//!   proxy-owned outbound connections.

#[cfg(feature = "sgx")]
use alloc::vec::Vec;

/// Header size: 1 byte msg_type + 4 bytes conn_id = 5.
pub const CHANNEL_MSG_HEADER: usize = 5;

/// Maximum data channel payload size: 1 MiB.
///
/// With the TCP proxy buffering full reads, typical messages are 1–64 KB.
/// The 1 MiB limit is a safety cap — large WASM uploads arrive as
/// multiple TCP segments anyway.
pub const MAX_CHANNEL_PAYLOAD: usize = 1024 * 1024;
/// Nominal host scheduling cadence. Ticks are untrusted hints, never time
/// evidence or consensus authority, and may be delayed by queue backpressure.
// Ten-millisecond retry hints must not wait for a hundred-millisecond tick.
// Both host and adopter derive their nominal counter from this exact constant.
pub const SCHEDULING_TICK_INTERVAL_MILLIS: u64 = 10;
pub const CONNECT_REQUEST_ID_BYTES: usize = core::mem::size_of::<u64>();

// ========================================================================
//  Message types
// ========================================================================

/// Data channel message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChannelMsgType {
    /// New TCP connection accepted (host → enclave).
    /// Payload: UTF-8 peer address string.
    TcpNew = 0x01,

    /// Raw TCP data (bidirectional).
    /// Payload: raw bytes (TLS records).
    TcpData = 0x02,

    /// Connection closed (bidirectional).
    /// Payload: empty.
    TcpClose = 0x03,

    /// Enclave data channel is ready (enclave → host).
    /// Sent once, right before the enclave enters the data channel
    /// event loop.  The TCP proxy must not accept connections until
    /// it has received this message.
    DataReady = 0x04,

    /// Request one asynchronous outbound TCP connection (enclave → host).
    /// The request uses conn_id zero; the host allocates the real ID.
    TcpConnect = 0x05,

    /// A host-assigned outbound connection completed (host → enclave).
    TcpConnected = 0x06,

    /// A host-assigned outbound connection failed (host → enclave).
    TcpConnectFailed = 0x07,

    /// New Unix-domain local-control connection (host → enclave).
    /// The host-provided class is routing metadata only, never authority.
    LocalControlNew = 0x08,
    /// Optional upstream peer link: enclave-assigned conn_id, UTF-8 endpoint.
    PeerTcpConnect = 0x09,
    /// Peer connect success, with an empty payload; failure is TcpClose.
    PeerTcpConnected = 0x0A,
    /// Untrusted scheduling tick, conn_id zero and empty payload.
    Tick = 0x0B,
    /// Enclave opts in with zero before output; host returns the cumulative
    /// bytes actually written to this socket. Untrusted flow control only.
    TcpWriteCredit = 0x0C,
    /// Optional enclave-directed socket-read pause/rearm revision. Inert flow
    /// control only; it cannot authorize application progress or persistence.
    TcpReadControl = 0x0D,
    /// Optional host-generated connection generation for read-control binding.
    TcpReadIdentity = 0x0E,
}

/// Bounded, non-sensitive reason for an asynchronous connect failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TcpConnectFailure {
    MalformedEndpoint = 0x01,
    ConnectionLimit = 0x02,
    SocketFailure = 0x03,
    Timeout = 0x04,
}

impl TcpConnectFailure {
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x01 => Some(Self::MalformedEndpoint),
            0x02 => Some(Self::ConnectionLimit),
            0x03 => Some(Self::SocketFailure),
            0x04 => Some(Self::Timeout),
            _ => None,
        }
    }
}

impl ChannelMsgType {
    /// Parse a message type from a byte.
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x01 => Some(Self::TcpNew),
            0x02 => Some(Self::TcpData),
            0x03 => Some(Self::TcpClose),
            0x04 => Some(Self::DataReady),
            0x05 => Some(Self::TcpConnect),
            0x06 => Some(Self::TcpConnected),
            0x07 => Some(Self::TcpConnectFailed),
            0x08 => Some(Self::LocalControlNew),
            0x09 => Some(Self::PeerTcpConnect),
            0x0A => Some(Self::PeerTcpConnected),
            0x0B => Some(Self::Tick),
            0x0C => Some(Self::TcpWriteCredit),
            0x0D => Some(Self::TcpReadControl),
            0x0E => Some(Self::TcpReadIdentity),
            _ => None,
        }
    }
}

// ========================================================================
//  Connection-id ranges
// ========================================================================

/// First conn_id of the proxy-assigned inbound *peer-port* range.
pub const CONN_ID_PEER_IN_BASE: u32 = 0x4000_0000;

/// First conn_id of the enclave-assigned *outbound* range.
pub const CONN_ID_OUTBOUND_BASE: u32 = 0x8000_0000;

/// Is this conn_id an inbound connection on the ingress port?
#[inline]
pub fn conn_id_is_ingress(conn_id: u32) -> bool {
    conn_id < CONN_ID_PEER_IN_BASE
}

/// Is this conn_id an inbound connection on the peer port?
#[inline]
pub fn conn_id_is_peer_inbound(conn_id: u32) -> bool {
    (CONN_ID_PEER_IN_BASE..CONN_ID_OUTBOUND_BASE).contains(&conn_id)
}

/// Is this conn_id an enclave-initiated outbound connection?
#[inline]
pub fn conn_id_is_outbound(conn_id: u32) -> bool {
    conn_id >= CONN_ID_OUTBOUND_BASE
}

// ========================================================================
//  Encoding / decoding
// ========================================================================

/// Encode a data channel message.
///
/// Format: `[u8 msg_type] [u32 conn_id LE] [payload]`
///
/// The caller writes the returned buffer into the SPSC queue (which adds
/// its own 4-byte length prefix).
/// Complete encoded message bytes, excluding the independently owned SPSC prefix.
pub fn channel_message_length(payload_bytes: usize) -> Option<usize> {
    CHANNEL_MSG_HEADER.checked_add(payload_bytes)
}

pub fn encode_channel_msg(msg_type: ChannelMsgType, conn_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf =
        Vec::with_capacity(channel_message_length(payload.len()).expect("channel length overflow"));
    buf.push(msg_type as u8);
    buf.extend_from_slice(&conn_id.to_le_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Decode a data channel message.
///
/// Returns `Some((msg_type, conn_id, payload))` on success.
pub fn decode_channel_msg(data: &[u8]) -> Option<(ChannelMsgType, u32, &[u8])> {
    if data.len() < CHANNEL_MSG_HEADER {
        return None;
    }
    let msg_type = ChannelMsgType::from_u8(data[0])?;
    let conn_id = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    let payload = &data[CHANNEL_MSG_HEADER..];

    if payload.len() > MAX_CHANNEL_PAYLOAD {
        return None; // reject oversized
    }

    Some((msg_type, conn_id, payload))
}

/// Convenience: encode a TcpNew message.
#[inline]
pub fn encode_tcp_new(conn_id: u32, peer_addr: &str) -> Vec<u8> {
    encode_channel_msg(ChannelMsgType::TcpNew, conn_id, peer_addr.as_bytes())
}

/// Announce a Unix-domain local-control connection.
#[inline]
pub fn encode_local_control_new(conn_id: u32) -> Vec<u8> {
    encode_channel_msg(
        ChannelMsgType::LocalControlNew,
        conn_id,
        b"unix:local-control",
    )
}

/// Convenience: encode a TcpData message.
#[inline]
pub fn encode_tcp_data(conn_id: u32, data: &[u8]) -> Vec<u8> {
    encode_channel_msg(ChannelMsgType::TcpData, conn_id, data)
}

/// Maximum unacknowledged TLS bytes on an opted-in ingress connection.
pub const TCP_WRITE_WINDOW: u64 = 2 * 1024 * 1024;

/// Cumulative counters reject replayed, over-issued and overflowing credits.
/// Credits cannot authenticate data, advance authority or certify durability.
#[derive(Default, Debug)]
pub struct TcpWriteWindow {
    sent: u64,
    written: u64,
}
impl TcpWriteWindow {
    pub fn available(&self) -> u64 {
        TCP_WRITE_WINDOW - (self.sent - self.written)
    }
    pub fn send(&mut self, bytes: u64) -> bool {
        if bytes > self.available() {
            return false;
        }
        let Some(next) = self.sent.checked_add(bytes) else {
            return false;
        };
        self.sent = next;
        true
    }
    pub fn acknowledge(&mut self, written: u64) -> bool {
        if written < self.written || written > self.sent {
            return false;
        }
        self.written = written;
        true
    }
}

/// Actual scalar codec width used by encoder, decoder and preallocation callers.
pub const TCP_WRITE_CREDIT_PAYLOAD_BYTES: usize = core::mem::size_of::<u64>();
pub fn encode_tcp_write_credit(conn_id: u32, written: u64) -> Vec<u8> {
    let payload: [u8; TCP_WRITE_CREDIT_PAYLOAD_BYTES] = written.to_le_bytes();
    encode_channel_msg(ChannelMsgType::TcpWriteCredit, conn_id, &payload)
}
pub fn decode_tcp_write_credit(payload: &[u8]) -> Option<u64> {
    let encoded: [u8; TCP_WRITE_CREDIT_PAYLOAD_BYTES] = payload.try_into().ok()?;
    Some(u64::from_le_bytes(encoded))
}

/// Convenience: encode a TcpClose message.
#[inline]
pub fn encode_tcp_close(conn_id: u32) -> Vec<u8> {
    encode_channel_msg(ChannelMsgType::TcpClose, conn_id, &[])
}

/// Request a host-owned asynchronous outbound connection.
#[inline]
pub fn encode_tcp_connect(request_id: u64, endpoint: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CONNECT_REQUEST_ID_BYTES + endpoint.len());
    payload.extend_from_slice(&request_id.to_le_bytes());
    payload.extend_from_slice(endpoint.as_bytes());
    encode_channel_msg(ChannelMsgType::TcpConnect, 0, &payload)
}

/// Report successful completion of a host-owned outbound connection.
#[inline]
pub fn encode_tcp_connected(request_id: u64, conn_id: u32) -> Vec<u8> {
    encode_channel_msg(
        ChannelMsgType::TcpConnected,
        conn_id,
        &request_id.to_le_bytes(),
    )
}

/// Request an optional upstream peer connection using its enclave-owned ID.
pub fn encode_peer_tcp_connect(conn_id: u32, endpoint: &str) -> Vec<u8> {
    encode_channel_msg(ChannelMsgType::PeerTcpConnect, conn_id, endpoint.as_bytes())
}

/// Report the successful completion of an enclave-ID peer connection.
pub fn encode_peer_tcp_connected(conn_id: u32) -> Vec<u8> {
    encode_channel_msg(ChannelMsgType::PeerTcpConnected, conn_id, &[])
}

/// Report failure of a host-owned outbound connection.
#[inline]
pub fn encode_tcp_connect_failed(request_id: u64, reason: TcpConnectFailure) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CONNECT_REQUEST_ID_BYTES + 1);
    payload.extend_from_slice(&request_id.to_le_bytes());
    payload.push(reason as u8);
    encode_channel_msg(ChannelMsgType::TcpConnectFailed, 0, &payload)
}

/// Decode a `TcpConnect` payload into its correlation ID and literal endpoint.
pub fn decode_tcp_connect(payload: &[u8]) -> Option<(u64, &str)> {
    if payload.len() <= CONNECT_REQUEST_ID_BYTES {
        return None;
    }
    let request_id = u64::from_le_bytes(payload[..CONNECT_REQUEST_ID_BYTES].try_into().ok()?);
    let endpoint = core::str::from_utf8(&payload[CONNECT_REQUEST_ID_BYTES..]).ok()?;
    Some((request_id, endpoint))
}

/// Decode a `TcpConnected` payload.
pub fn decode_tcp_connected(payload: &[u8]) -> Option<u64> {
    (payload.len() == CONNECT_REQUEST_ID_BYTES)
        .then(|| u64::from_le_bytes(payload.try_into().expect("length checked")))
}

/// Decode a `TcpConnectFailed` payload.
pub fn decode_tcp_connect_failed(payload: &[u8]) -> Option<(u64, TcpConnectFailure)> {
    if payload.len() != CONNECT_REQUEST_ID_BYTES + 1 {
        return None;
    }
    let request_id = u64::from_le_bytes(payload[..CONNECT_REQUEST_ID_BYTES].try_into().ok()?);
    let reason = TcpConnectFailure::from_u8(payload[CONNECT_REQUEST_ID_BYTES])?;
    Some((request_id, reason))
}

// ========================================================================
//  Tests
// ========================================================================

/// Optional bounded socket-read control. A newer revision replaces the prior
/// pause state; stale messages never rearm a newer pause. No authority follows.
pub const TCP_READ_CONTROL_WORD_BYTES: usize = core::mem::size_of::<u64>();
const TCP_READ_CONTROL_COUNTERS: usize = 2;
pub const TCP_READ_CONTROL_PAYLOAD_BYTES: usize =
    core::mem::size_of::<[u64; TCP_READ_CONTROL_COUNTERS]>() + core::mem::size_of::<u8>();
pub fn encode_tcp_read_control(
    conn_id: u32,
    generation: u64,
    revision: u64,
    paused: bool,
) -> Vec<u8> {
    let mut payload = [0u8; TCP_READ_CONTROL_PAYLOAD_BYTES];
    payload[..TCP_READ_CONTROL_WORD_BYTES].copy_from_slice(&generation.to_be_bytes());
    payload[TCP_READ_CONTROL_WORD_BYTES..TCP_READ_CONTROL_COUNTERS * TCP_READ_CONTROL_WORD_BYTES]
        .copy_from_slice(&revision.to_be_bytes());
    payload[TCP_READ_CONTROL_COUNTERS * TCP_READ_CONTROL_WORD_BYTES] = u8::from(paused);
    encode_channel_msg(ChannelMsgType::TcpReadControl, conn_id, &payload)
}
pub fn decode_tcp_read_control(payload: &[u8]) -> Option<(u64, u64, bool)> {
    if payload.len() != TCP_READ_CONTROL_PAYLOAD_BYTES
        || payload[TCP_READ_CONTROL_COUNTERS * TCP_READ_CONTROL_WORD_BYTES] > 1
    {
        return None;
    }
    let generation = u64::from_be_bytes(payload[..TCP_READ_CONTROL_WORD_BYTES].try_into().ok()?);
    let revision = u64::from_be_bytes(
        payload
            [TCP_READ_CONTROL_WORD_BYTES..TCP_READ_CONTROL_COUNTERS * TCP_READ_CONTROL_WORD_BYTES]
            .try_into()
            .ok()?,
    );
    (generation != 0 && revision != 0).then_some((
        generation,
        revision,
        payload[TCP_READ_CONTROL_COUNTERS * TCP_READ_CONTROL_WORD_BYTES] != 0,
    ))
}
pub fn encode_tcp_read_identity(conn_id: u32, generation: u64) -> Vec<u8> {
    encode_channel_msg(
        ChannelMsgType::TcpReadIdentity,
        conn_id,
        &generation.to_be_bytes(),
    )
}
pub fn decode_tcp_read_identity(payload: &[u8]) -> Option<u64> {
    let generation = u64::from_be_bytes(payload.try_into().ok()?);
    (generation != 0).then_some(generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_tcp_new() {
        let msg = encode_tcp_new(42, "127.0.0.1:8080");
        let (typ, id, payload) = decode_channel_msg(&msg).unwrap();
        assert_eq!(typ, ChannelMsgType::TcpNew);
        assert_eq!(id, 42);
        assert_eq!(core::str::from_utf8(payload).unwrap(), "127.0.0.1:8080");
    }

    #[test]
    fn test_roundtrip_local_control_new_is_a_distinct_ingress_class() {
        let msg = encode_local_control_new(43);
        let (typ, id, payload) = decode_channel_msg(&msg).unwrap();
        assert_eq!(typ, ChannelMsgType::LocalControlNew);
        assert_eq!(id, 43);
        assert_eq!(payload, b"unix:local-control");
    }

    #[test]
    fn test_roundtrip_tcp_data() {
        let control = encode_tcp_read_control(7, 9, 1, true);
        assert_eq!(
            control.len(),
            channel_message_length(TCP_READ_CONTROL_PAYLOAD_BYTES).unwrap()
        );
        assert!(channel_message_length(usize::MAX).is_none());
        let (kind, id, payload) = decode_channel_msg(&control).unwrap();
        assert_eq!((kind, id), (ChannelMsgType::TcpReadControl, 7));
        assert_eq!(decode_tcp_read_control(payload), Some((9, 1, true)));
        assert!(decode_tcp_read_control(&[0; TCP_READ_CONTROL_PAYLOAD_BYTES]).is_none());
        assert!(decode_tcp_read_control(&[0; TCP_READ_CONTROL_PAYLOAD_BYTES - 1]).is_none());
        let mut bad = payload.to_vec();
        bad[TCP_READ_CONTROL_PAYLOAD_BYTES - 1] = 2;
        assert!(decode_tcp_read_control(&bad).is_none());

        let data = vec![0x16, 0x03, 0x03, 0x00, 0x05]; // fake TLS record
        let msg = encode_tcp_data(99, &data);
        let (typ, id, payload) = decode_channel_msg(&msg).unwrap();
        assert_eq!(typ, ChannelMsgType::TcpData);
        assert_eq!(id, 99);
        assert_eq!(payload, &data[..]);
        let mut window = TcpWriteWindow::default();
        assert!(!window.acknowledge(1));
        assert!(window.send(TCP_WRITE_WINDOW));
        assert!(!window.send(1));
        assert!(window.acknowledge(17));
        assert!(window.acknowledge(17)); // duplicate adds no credit
        assert_eq!(window.available(), 17);
        assert!(!window.acknowledge(16));
        assert!(window.send(17));
        assert_eq!(window.available(), 0);
        assert!(!window.acknowledge(TCP_WRITE_WINDOW + 18));
        let encoded = encode_tcp_write_credit(99, TCP_WRITE_WINDOW);
        assert_eq!(
            encoded.len(),
            channel_message_length(TCP_WRITE_CREDIT_PAYLOAD_BYTES).unwrap()
        );
        let (kind, id, payload) = decode_channel_msg(&encoded).unwrap();
        assert_eq!((kind, id), (ChannelMsgType::TcpWriteCredit, 99));
        assert_eq!(decode_tcp_write_credit(payload), Some(TCP_WRITE_WINDOW));
        assert!(decode_tcp_write_credit(&[0; 7]).is_none());
        assert!(decode_tcp_write_credit(&[0; 9]).is_none());
        window.sent = u64::MAX;
        window.written = u64::MAX;
        assert!(!window.send(1));
    }

    #[test]
    fn test_roundtrip_tcp_close() {
        let msg = encode_tcp_close(7);
        let (typ, id, payload) = decode_channel_msg(&msg).unwrap();
        assert_eq!(typ, ChannelMsgType::TcpClose);
        assert_eq!(id, 7);
        assert!(payload.is_empty());
    }

    #[test]
    fn test_roundtrip_tcp_connect() {
        let msg = encode_peer_tcp_connect(0x8000_0001, "10.0.0.7:7400");
        let (typ, id, payload) = decode_channel_msg(&msg).unwrap();
        assert_eq!(typ, ChannelMsgType::PeerTcpConnect);
        assert_eq!(id, 0x8000_0001);
        assert_eq!(core::str::from_utf8(payload).unwrap(), "10.0.0.7:7400");
    }

    #[test]
    fn test_roundtrip_tcp_connected() {
        let msg = encode_peer_tcp_connected(0x8000_0001);
        let (typ, id, payload) = decode_channel_msg(&msg).unwrap();
        assert_eq!(typ, ChannelMsgType::PeerTcpConnected);
        assert_eq!(id, 0x8000_0001);
        assert!(payload.is_empty());
    }

    #[test]
    fn test_conn_id_ranges() {
        assert!(conn_id_is_ingress(1));
        assert!(conn_id_is_ingress(CONN_ID_PEER_IN_BASE - 1));
        assert!(!conn_id_is_ingress(CONN_ID_PEER_IN_BASE));
        assert!(conn_id_is_peer_inbound(CONN_ID_PEER_IN_BASE));
        assert!(conn_id_is_peer_inbound(CONN_ID_OUTBOUND_BASE - 1));
        assert!(!conn_id_is_peer_inbound(CONN_ID_OUTBOUND_BASE));
        assert!(conn_id_is_outbound(CONN_ID_OUTBOUND_BASE));
        assert!(conn_id_is_outbound(u32::MAX));
        assert!(!conn_id_is_outbound(CONN_ID_OUTBOUND_BASE - 1));
    }

    #[test]
    fn test_decode_too_short() {
        assert!(decode_channel_msg(&[0x01, 0x00]).is_none());
    }

    #[test]
    fn test_decode_unknown_type() {
        let mut msg = encode_tcp_data(1, b"hello");
        msg[0] = 0xFF; // corrupt type
        assert!(decode_channel_msg(&msg).is_none());
    }

    #[test]
    fn test_outbound_connect_roundtrip_uses_host_assigned_id() {
        let request = encode_tcp_connect(91, "127.0.0.1:8443");
        let (typ, conn_id, payload) = decode_channel_msg(&request).unwrap();
        assert_eq!(typ, ChannelMsgType::TcpConnect);
        assert_eq!(conn_id, 0);
        assert_eq!(decode_tcp_connect(payload), Some((91, "127.0.0.1:8443")));

        let connected = encode_tcp_connected(91, 77);
        let (typ, conn_id, payload) = decode_channel_msg(&connected).unwrap();
        assert_eq!(typ, ChannelMsgType::TcpConnected);
        assert_eq!(conn_id, 77);
        assert_eq!(decode_tcp_connected(payload), Some(91));

        let failed = encode_tcp_connect_failed(92, TcpConnectFailure::SocketFailure);
        let (typ, conn_id, payload) = decode_channel_msg(&failed).unwrap();
        assert_eq!(typ, ChannelMsgType::TcpConnectFailed);
        assert_eq!(conn_id, 0);
        assert_eq!(
            decode_tcp_connect_failed(payload),
            Some((92, TcpConnectFailure::SocketFailure))
        );
    }

    #[test]
    fn test_outbound_connect_decoders_reject_ambiguous_payloads() {
        assert!(decode_tcp_connect(&[0; 8]).is_none());
        assert!(decode_tcp_connected(&[0; 7]).is_none());
        assert!(decode_tcp_connect_failed(&[0; 8]).is_none());

        let mut unknown_reason = vec![0; 9];
        unknown_reason[8] = 0xff;
        assert!(decode_tcp_connect_failed(&unknown_reason).is_none());
    }
}
