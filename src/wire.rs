//! What the client, the launcher and the starter say to each other.
//!
//! A request is a fixed header and then the folder, the arguments and the environment, each
//! ended by a NUL. The client sends it over the socket, with its standard streams beside the
//! first byte, except those that are a terminal. The launcher hands the same bytes to the
//! starter. The launcher answers in frames: a kind, a length and that many bytes.

use std::ffi::CString;
use std::io::{self, Read, Write};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

pub const SOCKET: &str = "/run/recagent/launcher.sock";
/// Connecting here is the whole request: stop the AI of the account that connects. Root alone
/// says whose, a uid and a line end.
pub const STOP_SOCKET: &str = "/run/recagent/stop.sock";
/// The requests on their way to their starters, and how each mark ended.
pub const HANDOVER: &str = "/run/recagent/marks";

/// The most a request takes, header included. Linux itself takes no more than 6 MiB of
/// arguments and environment, and 2 MiB with the usual limits.
pub const MAX_REQUEST: usize = 4 << 20;
/// The most arguments, and the most variables.
const MAX_STRINGS: u32 = 1 << 16;
pub const HEADER: usize = 32;
const MAGIC: &[u8; 8] = b"recagnt1";

/// The program cannot be started: a sentence. Before [`ASK`], nobody was asked for a password.
pub const REFUSED: u8 = b'R';
/// The same because the account's AI is stopped.
pub const OFF: u8 = b'O';
/// Before it is started, the person's password is asked for: the body is a token of
/// [`is_token`], which the client gives to `sudo recagent-launcher --yes`. It answers with
/// [`DONE`] when that is done, or with [`WINDOW`]. Neither is a yes.
pub const ASK: u8 = b'A';
/// The client's answer: sudo has ended, so the launcher looks whether root said yes.
pub const DONE: u8 = b'y';
/// The client's answer: it has no terminal, so the launcher has polkit ask in a window.
pub const WINDOW: u8 = b'w';
/// It is being started: a sentence for the person or nothing, and beside it the master of the
/// new terminal, when there is one.
pub const STARTED: u8 = b'S';
/// It ended: one byte, its exit status.
pub const ENDED: u8 = b'E';
/// The account's AI is stopped: sentences for the person. [`REFUSED`] when something of it is not.
pub const STOPPED: u8 = b'H';

/// The first bytes of a request.
#[derive(Clone, Copy)]
pub struct Header {
    /// Which of the standard streams are a terminal.
    pub terminals: [bool; 3],
    pub umask: u32,
    /// The size of the person's terminal, or 0.
    pub rows: u16,
    pub columns: u16,
    args: u32,
    env: u32,
    /// The bytes after the header.
    pub length: usize,
}

impl Header {
    pub fn parse(bytes: &[u8; HEADER]) -> Option<Self> {
        let number = |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        let [terminals, umask, size, args, env, length] = [8, 12, 16, 20, 24, 28].map(number);
        let length = usize::try_from(length).ok()?;
        let fits = bytes.starts_with(MAGIC)
            && terminals < 8
            && umask <= 0o777
            && (1..=MAX_STRINGS).contains(&args)
            && env <= MAX_STRINGS
            && length <= MAX_REQUEST - HEADER;
        fits.then_some(Self {
            terminals: [0, 1, 2].map(|stream| terminals & (1 << stream) != 0),
            umask,
            rows: (size >> 16) as u16,
            columns: (size & 0xffff) as u16,
            args,
            env,
            length,
        })
    }
}

pub struct Request {
    pub folder: CString,
    pub args: Vec<CString>,
    pub env: Vec<CString>,
}

impl Request {
    /// The request in `payload`, when it holds exactly what the header says.
    pub fn parse(header: &Header, payload: &[u8]) -> Option<Self> {
        let mut strings = payload.split_inclusive(|&byte| byte == 0);
        let mut next = || CString::from_vec_with_nul(strings.next()?.to_vec()).ok();
        let folder = next()?;
        let args = (0..header.args).map(|_| next()).collect::<Option<Vec<_>>>()?;
        let env = (0..header.env).map(|_| next()).collect::<Option<Vec<_>>>()?;
        let whole = strings.next().is_none() && folder.to_bytes().starts_with(b"/") && !args.first()?.is_empty();
        whole.then_some(Self { folder, args, env })
    }

    /// The whole message, or nothing when it is over the limits.
    pub fn encode(&self, terminals: [bool; 3], umask: u32, rows: u16, columns: u16) -> Option<Vec<u8>> {
        let strings = || std::iter::once(&self.folder).chain(&self.args).chain(&self.env);
        let length: usize = strings().map(|text| text.as_bytes_with_nul().len()).sum();
        let bits = (0..3).filter(|&stream| terminals[stream]).map(|stream| 1 << stream).sum();
        let size = u32::from(rows) << 16 | u32::from(columns);
        let count = |strings: &[CString]| u32::try_from(strings.len()).ok();
        let mut message = MAGIC.to_vec();
        for number in [bits, umask, size, count(&self.args)?, count(&self.env)?, u32::try_from(length).ok()?] {
            message.extend_from_slice(&number.to_le_bytes());
        }
        for text in strings() {
            message.extend_from_slice(text.as_bytes_with_nul());
        }
        Header::parse(message.first_chunk()?)?;
        Some(message)
    }
}

/// Whether `text` is a token of [`ASK`]: 16 bytes in lowercase hex.
pub fn is_token(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|digit| matches!(digit, b'0'..=b'9' | b'a'..=b'f'))
}

/// One answer of the launcher, sent with [`send`] so that a descriptor can go beside it.
pub fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap_or(0).to_le_bytes();
    [&[kind], &length[..], body].concat()
}

/// The most bytes in a launcher answer frame body.
const MAX_FRAME_BODY: usize = 8 << 20;

/// The next frame, and the descriptor that came with it.
pub fn read_frame(stream: &UnixStream) -> io::Result<(u8, Vec<u8>, Option<OwnedFd>)> {
    let mut head = [0; 5];
    let mut fds = receive(stream, &mut head)?;
    if fds.len() > 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let length = usize::try_from(u32::from_le_bytes([head[1], head[2], head[3], head[4]])).map_err(|_| io::ErrorKind::InvalidData)?;
    if length > MAX_FRAME_BODY {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = Vec::new();
    stream.take(length as u64).read_to_end(&mut body)?;
    if body.len() != length {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok((head[0], body, fds.pop()))
}

/// Room for the control message of up to three descriptors, aligned as `cmsghdr` needs.
type Control = [u64; 8];

/// Sends `bytes`, with `fds` (at most three) beside the first one.
pub fn send(stream: &UnixStream, bytes: &[u8], fds: &[RawFd]) -> io::Result<()> {
    if fds.is_empty() {
        return (&*stream).write_all(bytes);
    }
    let data = size_of_val(fds) as libc::c_uint;
    let mut control: Control = [0; 8];
    let mut part = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
    // SAFETY: all-zero is a valid msghdr. Its pointers are to `part` and `control`, which
    // outlive the call; `control` is aligned for a cmsghdr and, with at most three
    // descriptors, larger than CMSG_SPACE of them, so the header and its data are inside it.
    let sent = unsafe {
        assert!(libc::CMSG_SPACE(data) as usize <= size_of::<Control>());
        let mut message: libc::msghdr = zeroed();
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = libc::CMSG_SPACE(data) as _;
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(data) as _;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast(), libc::CMSG_DATA(header), data as usize);
        loop {
            let s = libc::sendmsg(stream.as_raw_fd(), &message, libc::MSG_NOSIGNAL);
            if s < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break s;
        }
    };
    let sent = usize::try_from(sent).map_err(|_| io::Error::last_os_error())?;
    (&*stream).write_all(&bytes[sent..])
}

/// Fills `bytes`, and returns the descriptors that came with the first of them, all closed
/// on exec. More than there is room for are an error; how many are right is the caller's to say.
pub fn receive(mut stream: &UnixStream, bytes: &mut [u8]) -> io::Result<Vec<OwnedFd>> {
    let mut control: Control = [0; 8];
    let mut part = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
    let mut fds = Vec::new();
    let mut overflow = false;
    // SAFETY: as in `send`; the kernel writes at most the given lengths into `part` and
    // `control`, and the CMSG macros stay within what it wrote. Every descriptor in an
    // SCM_RIGHTS message is new and belongs to this process alone.
    let (received, flags) = unsafe {
        let mut message: libc::msghdr = zeroed();
        message.msg_iov = &mut part;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        let received = loop {
            message.msg_controllen = libc::CMSG_SPACE(3 * size_of::<RawFd>() as libc::c_uint) as _;
            message.msg_flags = 0;
            let r = libc::recvmsg(stream.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC);
            if r < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break r;
        };
        if received >= 0 {
            let cmsg_zero = libc::CMSG_LEN(0) as usize;
            let mut header = libc::CMSG_FIRSTHDR(&message);
            while !header.is_null() {
                let cmsg_len = (*header).cmsg_len as usize;
                if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS && cmsg_len >= cmsg_zero {
                    let data = cmsg_len - cmsg_zero;
                    for index in 0..data / size_of::<RawFd>() {
                        let fd = libc::CMSG_DATA(header).cast::<RawFd>().add(index).read_unaligned();
                        let owned = OwnedFd::from_raw_fd(fd);
                        if fds.len() < 3 {
                            fds.push(owned);
                        } else {
                            drop(owned);
                            overflow = true;
                        }
                    }
                }
                header = libc::CMSG_NXTHDR(&message, header);
            }
        }
        (received, message.msg_flags)
    };
    let received = usize::try_from(received).map_err(|_| io::Error::last_os_error())?;
    if received == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if flags & libc::MSG_CTRUNC != 0 || overflow {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.read_exact(&mut bytes[received..])?;
    Ok(fds)
}

/// The account and pid of the process that connected, as the kernel noted them then.
pub fn peer(stream: &UnixStream) -> io::Result<libc::ucred> {
    let mut peer = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `peer` has room for the `size` bytes the kernel may write.
    checked(unsafe {
        libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut peer).cast(), &mut size)
    })?;
    Ok(peer)
}

/// The number the kernel answers with, or its error.
pub fn checked(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Whether `fd` is a terminal, either end of one.
pub fn is_terminal(fd: RawFd) -> bool {
    // SAFETY: isatty takes any number and only asks the kernel about it.
    unsafe { libc::isatty(fd) == 1 }
}
