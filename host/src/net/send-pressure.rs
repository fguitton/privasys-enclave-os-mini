//! One-shot SIM input for a loopback fixture. The ordinary socket writes the
//! actual prefix; the next operation completes without writing to the socket.
use enclave_os_common::rpc::HonestRpcIdentity;
use std::{
    io::{self, Read},
    net::{SocketAddr, TcpStream},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

const TLS_HEADER: usize = 5;
const FULL_TLS_PAYLOAD: usize = 16_384 + 1 + 16;
static PORT: OnceLock<Option<u16>> = OnceLock::new();
static STATE: Mutex<State> = Mutex::new(State::Unarmed);

#[derive(Debug)]
pub(crate) struct Injection {
    identity: HonestRpcIdentity,
    fd: i32,
    port: u16,
    deadline_ms: u64,
    socket_local: SocketAddr,
    socket_peer: SocketAddr,
}

impl Injection {
    pub(crate) fn log(&self) {
        let identity = self.identity;
        log::info!(
            "HONEST-SIM-SEND-INJECTION: {{\"local\":{},\"local_generation\":{},\"operation\":{},\"socket\":{},\"port\":{},\"completed_wire_bytes\":{},\"accepted_bytes\":0,\"deadline_ms\":{},\"pid\":{},\"socket_local\":\"{}\",\"socket_peer\":\"{}\"}}",
            identity.node_id, identity.node_generation, identity.operation_id, self.fd, self.port,
            TLS_HEADER + FULL_TLS_PAYLOAD, self.deadline_ms, std::process::id(), self.socket_local,
            self.socket_peer,
        );
    }

    pub(crate) fn payload(&self) -> Vec<u8> {
        let mut payload = enclave_os_common::rpc::SIM_SEND_PRESSURE_REPLY.to_vec();
        payload.extend_from_slice(&self.deadline_ms.to_le_bytes());
        payload
    }
}

impl std::fmt::Display for Injection {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("one-shot SIM send pressure")
    }
}

impl std::error::Error for Injection {}

enum State {
    Unarmed,
    Prefix {
        fd: i32,
        remaining: usize,
        until: Instant,
    },
    Used,
}

pub(super) struct Offer(Option<(i32, usize)>);

impl Offer {
    pub(super) fn length(&self, ordinary: usize) -> usize {
        self.0.map_or(ordinary, |(_, length)| length)
    }

    pub(super) fn accept(&self, count: usize) -> io::Result<()> {
        let Some((fd, _)) = self.0 else {
            return Ok(());
        };
        let mut state = STATE
            .lock()
            .map_err(|_| io::Error::other("SIM send state"))?;
        if let State::Prefix {
            fd: owner,
            remaining,
            ..
        } = &mut *state
        {
            if *owner == fd && 0 < count && count <= *remaining {
                *remaining -= count;
                return Ok(());
            }
        }
        Err(io::Error::other("SIM send prefix accounting"))
    }
}

pub(super) fn offer(
    identity: Option<HonestRpcIdentity>,
    fd: i32,
    socket: &TcpStream,
    bytes: &[u8],
) -> anyhow::Result<Offer> {
    let Some(identity) = identity else {
        return Ok(Offer(None));
    };
    let port = PORT.get_or_init(|| {
        std::env::var("HONEST_SIM_SEND_PRESSURE_PORT")
            .ok()?
            .parse()
            .ok()
    });
    let Some(port) = port.filter(|port| {
        socket
            .peer_addr()
            .is_ok_and(|peer| peer.ip().is_loopback() && peer.port() == *port)
    }) else {
        return Ok(Offer(None));
    };

    let mut state = STATE
        .lock()
        .map_err(|_| io::Error::other("SIM send state"))?;
    if matches!(*state, State::Unarmed) {
        let first = TLS_HEADER + FULL_TLS_PAYLOAD;
        let header = |offset| bytes.get(offset..offset + TLS_HEADER);
        if !header(0).is_some_and(|row| {
            row[..3] == [23, 3, 3]
                && usize::from(u16::from_be_bytes([row[3], row[4]])) == FULL_TLS_PAYLOAD
        }) || !header(first).is_some_and(|row| row[..3] == [23, 3, 3])
        {
            return Ok(Offer(None));
        }
        *state = State::Prefix {
            fd,
            remaining: first,
            until: Instant::now() + Duration::from_secs(5),
        };
    }

    let State::Prefix {
        fd: owner,
        remaining,
        until,
    } = &*state
    else {
        return Ok(Offer(None));
    };
    if fd != *owner {
        return Err(io::Error::other("SIM send socket replaced").into());
    }
    if Instant::now() >= *until {
        *state = State::Used;
        return Err(io::Error::new(io::ErrorKind::TimedOut, "SIM send prefix timeout").into());
    }
    if *remaining == 0 {
        *state = State::Used;
        drop(state);
        let path = std::env::var_os("HONEST_SIM_SEND_PRESSURE_DEADLINE")
            .ok_or_else(|| io::Error::other("SIM recipient deadline absent"))?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("SIM recipient deadline is not a regular file").into());
        }
        let mut deadline = String::new();
        file.take(21).read_to_string(&mut deadline)?;
        let deadline_ms = deadline.parse::<u64>()?;
        return Err(Injection {
            identity,
            fd,
            port,
            deadline_ms,
            socket_local: socket.local_addr()?,
            socket_peer: socket.peer_addr()?,
        }
        .into());
    }
    Ok(Offer(Some((fd, bytes.len().min(*remaining)))))
}
