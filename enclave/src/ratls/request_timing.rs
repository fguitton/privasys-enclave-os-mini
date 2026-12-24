//! Opt-in application-byte observations for an attested workflow TLS session.
//! The clock and host log are untrusted. Neither affects protocol decisions.
//! Only successful nonempty rustls plaintext reads and writes mark byte edges.
//! Network and proxy delays outside these boundaries require separate evidence.
use enclave_os_common::{
    modules::HONEST_PROPOSAL_ROUTE,
    protocol::{HttpMethod, HttpRequest},
};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[cfg(any(target_env = "sgx", target_vendor = "teaclave"))]
pub(super) fn now() -> Option<u64> {
    crate::ocall::untrusted_monotonic_nanos()
}

#[cfg(not(any(target_env = "sgx", target_vendor = "teaclave")))]
pub(super) fn now() -> Option<u64> {
    static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    u64::try_from(
        ORIGIN
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_nanos(),
    )
    .ok()
}

fn publish(tag: &str, row: &impl serde::Serialize) {
    let Ok(row) = serde_json::to_string(row) else {
        return;
    };
    #[cfg(any(target_env = "sgx", target_vendor = "teaclave"))]
    enclave_os_common::enclave_log_info!("{} {}", tag, row);
    #[cfg(not(any(target_env = "sgx", target_vendor = "teaclave")))]
    eprintln!("{} {}", tag, row);
}

pub(crate) fn terminal_count() -> u64 {
    SEQUENCE.load(Ordering::Relaxed)
}

type Stamp = Option<u64>;

// Unparsed bytes can include the next keep-alive request. Retain both ends
// without retaining any plaintext or allocating a record per fragment. If a
// pipeline cut lies inside discarded interior history, censor that edge.
#[derive(Default)]
struct Input {
    bytes: usize,
    first: Stamp,
    first_len: usize,
    last: Stamp,
    last_len: usize,
}

impl Input {
    fn append(&mut self, bytes: usize, at: Stamp) {
        if self.bytes == 0 {
            self.first = at;
            self.first_len = bytes;
        }
        // The actual bounded HTTP buffers own these bytes.
        self.bytes += bytes;
        self.last = at;
        self.last_len = bytes;
    }

    fn at(&self, index: usize) -> Stamp {
        if index < self.first_len {
            self.first
        } else if index >= self.bytes - self.last_len {
            self.last
        } else {
            None
        }
    }

    fn take(&mut self, total: usize) -> Exchange {
        let used = total.min(self.bytes);
        let mut exchange = Exchange {
            first: self.first,
            remaining: total - used,
            request_bytes: used,
            ..Exchange::default()
        };
        if used == total && used > 0 {
            exchange.last = self.at(used - 1);
        }
        if used == self.bytes {
            *self = Self::default();
        } else {
            self.first = self.at(used);
            self.bytes -= used;
            self.first_len = self.first_len.saturating_sub(used);
            self.last_len = self.last_len.min(self.bytes);
            if self.last_len == self.bytes {
                self.first_len = self.bytes;
            }
        }
        exchange
    }
}

#[derive(Default)]
struct Exchange {
    quote: [Stamp; 2],
    first: Stamp,
    last: Stamp,
    remaining: usize,
    proposal: Option<bool>,
    has_body: Option<bool>,
    status: Option<u16>,
    response_first: Stamp,
    response_last: Stamp,
    request_bytes: usize,
    response_bytes: usize,
}

#[derive(serde::Serialize)]
struct Observation {
    quote_edges_ns: [Stamp; 2],
    sequence: u64,
    request_ordinal: u64,
    channel_binding_sha256: Option<String>,
    proposal: Option<bool>,
    has_body: Option<bool>,
    http_status: Option<u16>,
    request_bytes: Option<usize>,
    response_bytes: Option<usize>,
    request_first_ns: Stamp,
    request_last_ns: Stamp,
    response_first_ns: Stamp,
    response_last_ns: Stamp,
    termination_ns: Stamp,
    success: bool,
}

#[derive(Default)]
pub(super) struct Session {
    binding: Option<[u8; 32]>,
    ordinal: u64,
    pending: Input,
    active: Option<Exchange>,
    #[cfg(test)]
    pub(super) observed: Vec<serde_json::Value>,
}

impl Session {
    pub(super) fn observe_quote<T>(&mut self, obtain: impl FnOnce() -> T) -> T {
        let Some(request) = &mut self.active else {
            return obtain();
        };
        let start = now();
        let result = obtain();
        request.quote = [start, now()];
        result
    }

    pub(super) fn needs_binding(&self) -> bool {
        self.binding.is_none()
    }

    pub(super) fn received(&mut self, bytes: usize, at: Stamp, binder: Option<[u8; 32]>) {
        if let Some(exporter) = binder {
            use ring::digest;
            self.binding = digest::digest(&digest::SHA256, &exporter)
                .as_ref()
                .try_into()
                .ok();
        }
        let mut pending = bytes;
        if let Some(current) = &mut self.active {
            if current.remaining > 0 {
                let consumed = current.remaining.min(bytes);
                current.request_bytes += consumed;
                current.remaining -= consumed;
                pending -= consumed;
                if current.remaining == 0 {
                    current.last = at;
                }
            }
        }
        if pending > 0 {
            self.pending.append(pending, at);
        }
    }

    // Use the authenticated session's existing parser and stream framing.
    // A streaming body may finish in a later turn or share a read with its successor.
    pub(super) fn framed(&mut self, request: &HttpRequest, total: usize, body: bool) {
        self.finish(false);
        let mut current = self.pending.take(total);
        current.proposal =
            Some(request.method == HttpMethod::Post && request.path == HONEST_PROPOSAL_ROUTE);
        current.has_body = Some(body);
        self.active = Some(current);
    }

    fn unfinished(&mut self) {
        if self.active.is_none() && self.pending.bytes != 0 {
            self.active = Some(Exchange {
                first: self.pending.first,
                ..Exchange::default()
            });
            self.pending = Input::default();
        }
    }

    pub(super) fn respond(&mut self, status: u16) {
        // A parse refusal can have an answer without a complete request.
        self.unfinished();
        if let Some(current) = &mut self.active {
            current.status = Some(status);
        }
    }

    pub(super) fn written(&mut self, bytes: usize, at: Stamp) {
        if let Some(current) = &mut self.active {
            if current.response_bytes == 0 {
                current.response_first = at;
            }
            current.response_bytes += bytes;
            current.response_last = at;
        }
    }

    pub(super) fn complete(&mut self) {
        self.finish(true);
    }

    fn finish(&mut self, complete: bool) {
        let Some(current) = self.active.take() else {
            return;
        };
        let termination = if !complete || current.remaining != 0 || current.proposal.is_none() {
            now()
        } else {
            None
        };
        self.ordinal += 1;
        let binding = self.binding.map(|hash| {
            use std::fmt::Write;
            let mut value = String::with_capacity(64);
            for byte in hash {
                let _ = write!(value, "{byte:02x}");
            }
            value
        });
        let row = Observation {
            quote_edges_ns: current.quote,
            sequence: SEQUENCE.fetch_add(1, Ordering::Relaxed),
            request_ordinal: self.ordinal,
            channel_binding_sha256: binding,
            proposal: current.proposal,
            has_body: current.has_body,
            http_status: current.status,
            request_bytes: (current.proposal.is_some() && current.remaining == 0)
                .then_some(current.request_bytes),
            response_bytes: (complete && current.response_bytes > 0)
                .then_some(current.response_bytes),
            request_first_ns: current.first,
            request_last_ns: current.last,
            response_first_ns: current.response_first,
            response_last_ns: if complete {
                current.response_last
            } else {
                None
            },
            termination_ns: termination,
            success: complete
                && current.response_bytes > 0
                && current.remaining == 0
                && current.proposal.is_some()
                && current
                    .status
                    .is_some_and(|status| (200..300).contains(&status)),
        };
        #[cfg(test)]
        self.observed.push(serde_json::to_value(&row).unwrap());
        publish("MINI-HTTP-TIMING", &row);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.finish(false);
        self.unfinished();
        self.finish(false);
    }
}

#[cfg(test)]
pub(super) fn check_interruption() {
    let mut session = Session::default();
    session.received(1, Some(1), None);
    session.respond(400);
    assert_eq!(session.observe_quote(|| 42), 42);
    session.written(2, None);
    session.written(3, Some(4));
    session.finish(false);
    let row = &session.observed[0];
    assert!(row["quote_edges_ns"][0].is_u64());
    assert!(row["quote_edges_ns"][1].as_u64() >= row["quote_edges_ns"][0].as_u64());
    assert_eq!(row["success"], false);
    assert!(row["sequence"].as_u64().unwrap() < terminal_count());
    assert!(row["channel_binding_sha256"].is_null());
    assert!(row["request_bytes"].is_null());
    assert!(row["response_bytes"].is_null());
    assert!(row["request_last_ns"].is_null());
    assert!(row["response_first_ns"].is_null());
    assert!(row["response_last_ns"].is_null());
    assert!(row["termination_ns"].is_u64());

    let mut input = Input::default();
    for sample in 1..=4 {
        input.append(3, Some(sample));
    }
    let first = input.take(5);
    assert_eq!(first.first, Some(1));
    assert_eq!(first.last, None, "do not guess a buried pipeline boundary");
    let second = input.take(7);
    assert_eq!(second.first, None);
    assert_eq!(second.last, Some(4));
}
