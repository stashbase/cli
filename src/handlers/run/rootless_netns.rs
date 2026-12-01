//! Binding the credential proxy inside rootless Docker's network namespace.
//!
//! With rootless Docker, bridge networks live in the namespace that
//! rootlesskit creates, so a per-run network's gateway address (for example
//! `172.18.0.1`) does not exist on the host and binding to it fails with
//! `EADDRNOTAVAIL`. Instead, a short-lived forked child joins rootlesskit's
//! user and network namespaces, binds and listens there, and hands the
//! listening socket back over a Unix socket (`SCM_RIGHTS`). The proxy keeps
//! running in this process: it accepts the container's connections through
//! that socket and makes its own outbound connections from the host network
//! as before, and the run network stays `--internal`.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;

/// The namespace files to join: rootless Docker's user namespace and the
/// network namespace that holds its bridge networks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Namespaces {
    pub user: PathBuf,
    pub net: PathBuf,
}

impl Namespaces {
    fn of_pid(pid: u32) -> Self {
        Self {
            user: PathBuf::from(format!("/proc/{pid}/ns/user")),
            net: PathBuf::from(format!("/proc/{pid}/ns/net")),
        }
    }
}

/// Finds rootless Docker's namespaces for this user, if it is running.
///
/// The user namespace is that of rootlesskit's child
/// (`$XDG_RUNTIME_DIR/dockerd-rootless/child_pid`). With `--detach-netns`
/// (the default in recent Docker releases) the child and `dockerd` both stay
/// in the host network namespace, and the bridges live in a detached one
/// that rootlesskit bind-mounts at `<state-dir>/netns` inside the child's
/// mount namespace; it is reached through `/proc/<child>/root`, the same
/// path slirp4netns is given. Without detach-netns the child's own network
/// namespace is the right one.
pub(crate) fn rootless_docker_namespaces() -> Option<Namespaces> {
    let state_dir = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?).join("dockerd-rootless");
    let pid = parse_child_pid(&std::fs::read_to_string(state_dir.join("child_pid")).ok()?)?;
    let mut namespaces = Namespaces::of_pid(pid);
    let detached = PathBuf::from(format!("/proc/{pid}/root"))
        .join(state_dir.join("netns").strip_prefix("/").ok()?);
    if is_network_namespace(&detached) {
        namespaces.net = detached;
    }
    Some(namespaces)
}

/// True when `path` is a network namespace (an `nsfs` file), not just the
/// empty placeholder file a bind mount is made on.
fn is_network_namespace(path: &std::path::Path) -> bool {
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    unsafe { libc::ioctl(file.as_raw_fd(), NS_GET_NSTYPE) == libc::CLONE_NEWNET }
}

/// `NS_GET_NSTYPE` from `<linux/nsfs.h>`: `_IO(0xb7, 0x3)`.
const NS_GET_NSTYPE: libc::Ioctl = 0xb703;

fn parse_child_pid(raw: &str) -> Option<u32> {
    raw.trim().parse().ok().filter(|pid| *pid > 0)
}

fn open_ns(path: &std::path::Path) -> io::Result<OwnedFd> {
    let file = std::fs::File::open(path)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))?;
    Ok(OwnedFd::from(file))
}

fn cvt(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Binds a TCP listener to `address` inside `namespaces` and returns it to
/// this process.
pub(crate) fn bind_in_netns(
    namespaces: &Namespaces,
    address: SocketAddr,
) -> io::Result<std::net::TcpListener> {
    let SocketAddr::V4(address) = address else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "only IPv4 gateway addresses are supported",
        ));
    };
    let user_ns = open_ns(&namespaces.user)?;
    let net_ns = open_ns(&namespaces.net)?;

    let mut pair = [0 as RawFd; 2];
    cvt(unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    })?;
    let parent_end = unsafe { OwnedFd::from_raw_fd(pair[0]) };
    let child_end = unsafe { OwnedFd::from_raw_fd(pair[1]) };

    // Everything the child needs is prepared before `fork`: this process is
    // multithreaded, so the child may only make raw system calls.
    let sockaddr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: address.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(Ipv4Addr::octets(address.ip())),
        },
        sin_zero: [0; 8],
    };

    let child = cvt(unsafe { libc::fork() })?;
    if child == 0 {
        // Child: single-threaded, so joining a user namespace is allowed.
        let errno = unsafe {
            bind_and_send(
                user_ns.as_raw_fd(),
                net_ns.as_raw_fd(),
                child_end.as_raw_fd(),
                &sockaddr,
            )
        };
        unsafe { libc::_exit(if errno == 0 { 0 } else { 1 }) };
    }
    drop(child_end);
    drop(user_ns);
    drop(net_ns);

    let received = receive_listener(parent_end.as_raw_fd());
    let mut status = 0;
    unsafe { libc::waitpid(child, &mut status, 0) };
    let listener = received?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Runs in the forked child. Returns 0 after sending the listener, or the
/// errno of the step that failed; the parent gets `step << 16 | errno` as 4 bytes.
unsafe fn bind_and_send(
    user_ns: RawFd,
    net_ns: RawFd,
    channel: RawFd,
    sockaddr: &libc::sockaddr_in,
) -> libc::c_int {
    let errno = || unsafe { *libc::__errno_location() };
    let fail = |code: libc::c_int| {
        let bytes = code.to_ne_bytes();
        unsafe { libc::write(channel, bytes.as_ptr().cast(), bytes.len()) };
        code
    };
    if unsafe { libc::setns(user_ns, libc::CLONE_NEWUSER) } != 0 {
        return fail(1 << 16 | errno());
    }
    if unsafe { libc::setns(net_ns, libc::CLONE_NEWNET) } != 0 {
        return fail(2 << 16 | errno());
    }
    let socket = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if socket < 0 {
        return fail(3 << 16 | errno());
    }
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            socket,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if unsafe {
        libc::bind(
            socket,
            (sockaddr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } != 0
    {
        return fail(4 << 16 | errno());
    }
    if unsafe { libc::listen(socket, 1024) } != 0 {
        return fail(5 << 16 | errno());
    }

    // Send the listener with a zero status word.
    let mut status = 0 as libc::c_int;
    let mut iov = libc::iovec {
        iov_base: (&mut status as *mut libc::c_int).cast(),
        iov_len: std::mem::size_of::<libc::c_int>(),
    };
    let mut control = [0u8; 64];
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = space as _;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(header).cast::<RawFd>(), socket);
    }
    if unsafe { libc::sendmsg(channel, &message, 0) } < 0 {
        return errno();
    }
    0
}

fn receive_listener(channel: RawFd) -> io::Result<std::net::TcpListener> {
    let mut status = 0 as libc::c_int;
    let mut iov = libc::iovec {
        iov_base: (&mut status as *mut libc::c_int).cast(),
        iov_len: std::mem::size_of::<libc::c_int>(),
    };
    let mut control = [0u8; 64];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len() as _;
    let read = unsafe { libc::recvmsg(channel, &mut message, libc::MSG_CMSG_CLOEXEC) };
    if read < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut descriptor = None;
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                descriptor = Some(std::ptr::read_unaligned(
                    libc::CMSG_DATA(header).cast::<RawFd>(),
                ));
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    match descriptor {
        Some(fd) => Ok(unsafe { std::net::TcpListener::from_raw_fd(fd) }),
        None if read as usize == std::mem::size_of::<libc::c_int>() && status != 0 => {
            let step = match status >> 16 {
                1 => "joining the user namespace",
                2 => "joining the network namespace",
                3 => "creating the socket",
                4 => "binding",
                5 => "listening",
                _ => "preparing the listener",
            };
            let error = io::Error::from_raw_os_error(status & 0xffff);
            Err(io::Error::new(error.kind(), format!("{step}: {error}")))
        }
        None => Err(io::Error::other(
            "the namespace helper exited without returning a socket",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_child_pid_file() {
        assert_eq!(parse_child_pid("1234\n"), Some(1234));
        assert_eq!(parse_child_pid(""), None);
        assert_eq!(parse_child_pid("0"), None);
        assert_eq!(parse_child_pid("abc"), None);
    }

    /// Needs `unshare` and unprivileged user namespaces; run with
    /// `cargo test -- --ignored binds_inside`.
    #[test]
    #[ignore]
    fn binds_inside_another_user_and_network_namespace() {
        let mut holder = std::process::Command::new("unshare")
            .args(["-Urn", "sh", "-c", "ip link set lo up; sleep 30"])
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let pid = holder.id();
        let host_net = std::fs::read_link("/proc/self/ns/net").unwrap();
        assert_ne!(
            std::fs::read_link(format!("/proc/{pid}/ns/net")).unwrap(),
            host_net
        );

        let listener =
            bind_in_netns(&Namespaces::of_pid(pid), "127.0.0.1:0".parse().unwrap()).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_ne!(port, 0);
        // The port lives in the other namespace: the host has no listener there.
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
        holder.kill().unwrap();
        holder.wait().unwrap();
    }

    #[test]
    fn recognises_network_namespace_files() {
        assert!(is_network_namespace(std::path::Path::new(
            "/proc/self/ns/net"
        )));
        assert!(!is_network_namespace(std::path::Path::new(
            "/proc/self/ns/user"
        )));
        assert!(!is_network_namespace(std::path::Path::new(
            "/proc/self/status"
        )));
        assert!(!is_network_namespace(std::path::Path::new("/nonexistent")));
    }

    #[test]
    fn rejects_ipv6_addresses() {
        let error = bind_in_netns(&Namespaces::of_pid(1), "[::1]:0".parse().unwrap()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
