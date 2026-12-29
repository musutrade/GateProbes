//! Private lifecycle Unix HTTP subset. No proxy/env/CLI, redirects, compression,
//! unbounded framing or absence inference. Filesystem revalidation is not timed.
use crate::{socket_identity::SocketIdentity, Result};
use gatehouse_runtime_protocol::lifecycle::wire::EngineBinding;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, net::UnixStream},
    },
    time::{Duration, Instant},
};

const ERROR: &str = "runtime HTTP rejected";
const HEADER_LIMIT: usize = 16_384;
const BODY_LIMIT: usize = 1_048_576;
pub(crate) struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}

fn budget(deadline: Instant, cancelled: &impl Fn() -> bool) -> Result<()> {
    if cancelled() || Instant::now() >= deadline {
        Err(ERROR)
    } else {
        Ok(())
    }
}
fn wait(fd: i32, events: i16, deadline: Instant, cancelled: &impl Fn() -> bool) -> Result<()> {
    loop {
        budget(deadline, cancelled)?;
        let millis = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, 50) as i32;
        let mut poll = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut poll, 1, millis) };
        if result < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ERROR);
        }
        if result > 0 {
            budget(deadline, cancelled)?;
            return Ok(());
        }
    }
}
fn connect(
    socket: &SocketIdentity<'_>,
    deadline: Instant,
    cancelled: &impl Fn() -> bool,
) -> Result<UnixStream> {
    let path = socket.path().as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path.is_empty() || path.len() >= address.sun_path.len() || path.contains(&0) {
        return Err(ERROR);
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (target, byte) in address.sun_path.iter_mut().zip(path) {
        *target = *byte as libc::c_char;
    }
    budget(deadline, cancelled)?;
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(ERROR);
    }
    // SAFETY: the freshly allocated descriptor is now exclusively owned.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let result = unsafe {
        libc::connect(
            fd,
            (&address as *const libc::sockaddr_un).cast(),
            std::mem::size_of_val(&address) as libc::socklen_t,
        )
    };
    if result != 0 {
        // EAGAIN (Unix listen backlog full) is refused, not mistaken for a
        // completed asynchronous connection. EINPROGRESS uses SO_ERROR.
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(ERROR);
        }
        wait(fd, libc::POLLOUT, deadline, cancelled)?;
        if stream.take_error().map_err(|_| ERROR)?.is_some() {
            return Err(ERROR);
        }
    }
    budget(deadline, cancelled)?;
    socket.check_peer(stream.as_raw_fd())?;
    Ok(stream)
}
fn receive(
    stream: &mut UnixStream,
    bytes: &mut [u8],
    deadline: Instant,
    cancelled: &impl Fn() -> bool,
) -> Result<usize> {
    loop {
        budget(deadline, cancelled)?;
        match stream.read(bytes) {
            Ok(0) => return Err(ERROR),
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait(stream.as_raw_fd(), libc::POLLIN, deadline, cancelled)?
            }
            Err(_) => return Err(ERROR),
        }
    }
}
fn send(
    stream: &mut UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
    cancelled: &impl Fn() -> bool,
) -> Result<()> {
    while !bytes.is_empty() {
        budget(deadline, cancelled)?;
        match stream.write(bytes) {
            Ok(0) => return Err(ERROR),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait(stream.as_raw_fd(), libc::POLLOUT, deadline, cancelled)?
            }
            Err(_) => return Err(ERROR),
        }
    }
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
enum Framing {
    Length(usize),
    Chunked,
}
mod chunked;
fn headers(raw: &[u8]) -> Result<(u16, Framing)> {
    let raw = std::str::from_utf8(raw).map_err(|_| ERROR)?;
    let mut lines = raw.split("\r\n");
    let status_line = lines.next().ok_or(ERROR)?;
    let mut status = status_line.splitn(3, ' ');
    let protocol = status.next();
    if !matches!(protocol, Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(ERROR);
    }
    let code = status.next().ok_or(ERROR)?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ERROR);
    }
    let code: u16 = code.parse().map_err(|_| ERROR)?;
    if !(200..=599).contains(&code)
        || !status
            .next()
            .unwrap_or("")
            .bytes()
            .all(|b| (32..=126).contains(&b))
    {
        return Err(ERROR);
    }
    let mut fields = BTreeMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(ERROR)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            || !value.bytes().all(|b| b == b'\t' || (32..=126).contains(&b))
        {
            return Err(ERROR);
        }
        if fields
            .insert(name.to_ascii_lowercase(), value.trim_matches([' ', '\t']))
            .is_some()
            || fields.len() > 64
        {
            return Err(ERROR);
        }
    }
    if fields.contains_key("trailer")
        || fields
            .get("content-encoding")
            .is_some_and(|s| *s != "identity")
    {
        return Err(ERROR);
    }
    if let Some(encoding) = fields.get("transfer-encoding") {
        if protocol != Some("HTTP/1.1")
            || !encoding.eq_ignore_ascii_case("chunked")
            || fields.contains_key("content-length")
            || matches!(code, 204 | 304)
        {
            return Err(ERROR);
        }
        return Ok((code, Framing::Chunked));
    }
    let length = match fields.get("content-length") {
        Some(length) => *length,
        None if matches!(code, 204 | 304) => "0",
        None => return Err(ERROR),
    };
    if length.len() > 10 || length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ERROR);
    }
    let count: usize = length.parse().map_err(|_| ERROR)?;
    if count > BODY_LIMIT || count.to_string() != length {
        return Err(ERROR);
    }
    if matches!(code, 204 | 304) && count != 0 {
        return Err(ERROR);
    }
    Ok((code, Framing::Length(count)))
}

struct BufferedStream<'a, F: Fn() -> bool> {
    stream: UnixStream,
    buf: Vec<u8>,
    pos: usize,
    deadline: Instant,
    cancelled: &'a F,
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

impl<'a, F: Fn() -> bool> BufferedStream<'a, F> {
    fn new(stream: UnixStream, deadline: Instant, cancelled: &'a F) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
            deadline,
            cancelled,
        }
    }

    fn read_headers(&mut self) -> Result<(u16, Framing)> {
        let mut search_from = 0usize;
        loop {
            if let Some(rel) = find_header_end(&self.buf[search_from..]) {
                let end = search_from + rel;
                if end + 4 > HEADER_LIMIT {
                    return Err(ERROR);
                }
                self.pos = end + 4;
                return headers(&self.buf[..end]);
            }
            if self.buf.len() >= HEADER_LIMIT {
                return Err(ERROR);
            }
            search_from = self.buf.len().saturating_sub(3);
            let mut chunk = [0u8; 4096];
            let n = receive(&mut self.stream, &mut chunk, self.deadline, self.cancelled)?;
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn read_exact(&mut self, mut out: &mut [u8]) -> Result<()> {
        let available = self.buf.len() - self.pos;
        if available > 0 {
            let take = available.min(out.len());
            out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
            self.pos += take;
            out = &mut out[take..];
        }
        let mut offset = 0;
        while offset < out.len() {
            offset += receive(
                &mut self.stream,
                &mut out[offset..],
                self.deadline,
                self.cancelled,
            )?;
        }
        Ok(())
    }

    fn reject_trailing(&mut self) -> Result<()> {
        if self.pos < self.buf.len() {
            return Err(ERROR);
        }
        // Refuse already available trailing bytes; do not wait for EOF on a
        // keep-alive peer. Delayed extra bytes are outside this framing subset.
        let mut extra = [0];
        match self.stream.read(&mut extra) {
            Ok(0) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(()),
            _ => Err(ERROR),
        }
    }
}

fn validate_request(method: &str, path: &str, body: &[u8], deadline: Instant) -> Result<()> {
    if deadline.saturating_duration_since(Instant::now()) > Duration::from_secs(30)
        || !matches!(method, "GET" | "POST" | "DELETE")
        || !path.starts_with('/')
        || path.len() > 4096
        || !path.bytes().all(|b| (33..=126).contains(&b))
        || body.len() > 65536
        || (method != "POST" && !body.is_empty())
    {
        return Err(ERROR);
    }
    Ok(())
}

pub(crate) fn exchange(
    socket: &SocketIdentity<'_>,
    method: &str,
    path: &str,
    body: &[u8],
    deadline: Instant,
    cancelled: &impl Fn() -> bool,
) -> Result<Reply> {
    validate_request(method, path, body, deadline)?;
    socket.revalidate()?;
    let mut stream = connect(socket, deadline, cancelled)?;
    let header = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    send(&mut stream, header.as_bytes(), deadline, cancelled)?;
    send(&mut stream, body, deadline, cancelled)?;
    let mut reader = BufferedStream::new(stream, deadline, cancelled);
    let (status, framing) = reader.read_headers()?;
    let body = match framing {
        Framing::Length(length) => {
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes)?;
            bytes
        }
        Framing::Chunked => chunked::decode(|bytes| reader.read_exact(bytes))?,
    };
    reader.reject_trailing()?;
    drop(reader);
    socket.revalidate()?;
    budget(deadline, cancelled)?;
    Ok(Reply { status, body })
}

pub(crate) fn exchange_with_config(
    config: &EngineBinding,
    socket: &SocketIdentity<'_>,
    method: &str,
    path: &str,
    body: &[u8],
    deadline: Instant,
    cancelled: &impl Fn() -> bool,
) -> Result<Reply> {
    config.validate().map_err(|_| ERROR)?;
    if !socket.matches_binding(config) {
        return Err(ERROR);
    }
    exchange(socket, method, path, body, deadline, cancelled)
}
