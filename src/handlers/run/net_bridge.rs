//! The network boundary of a native sandboxed run on Linux.
//!
//! The agent runs under `bwrap --unshare-net`: a network namespace of its own with only a
//! loopback interface, so a process that ignores `HTTP(S)_PROXY` has no route anywhere. (A
//! `systemd-run --user` scope accepts `IPAddressDeny=` but doesn't enforce it, since loading
//! the cgroup BPF filter needs root, so it is not a boundary.)
//!
//! The proxy stays in this process on the host's loopback. A Unix socket carries connections
//! across: this process accepts on it and connects to the proxy, and inside the namespace this
//! same binary, started as `stashbase __stashbase-net-bridge <socket> <address> -- <command>`,
//! listens on the proxy's address, forwards each connection to the socket and runs the command.
//! The agent's proxy variables stay unchanged.
//!
//! A network namespace doesn't cover Unix sockets bound to a path: `docker.sock`, the D-Bus
//! user bus (`systemd-run --user`), a tmux server, ssh-agent. Any of them would let the agent
//! act outside the namespace, so the bridge starts the agent behind a seccomp filter that
//! refuses `socket(AF_UNIX, ..)` (and `io_uring_setup`, whose socket operations seccomp can't
//! see), like Seatbelt's Unix-socket rules on macOS. `socketpair` stays allowed for ordinary
//! IPC. The filter has no opt-out, `allow_network_listeners` included: seccomp can't tell one
//! socket path from another, and any opening would include docker.sock. VM sockets (`AF_VSOCK`)
//! are refused too: a network namespace doesn't cover them, and in a virtual machine they reach
//! the host.

use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;

/// First argument that starts this binary as the bridge inside the namespace.
pub(crate) const BRIDGE_ARG: &str = "__stashbase-net-bridge";

/// Socket directories this process made, removed when it exits.
static SOCKET_DIRS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

pub(crate) fn is_bridge() -> bool {
    std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == BRIDGE_ARG)
}

/// Copies both ways until each side closes.
fn splice(tcp: TcpStream, unix: UnixStream) {
    let (Ok(mut tcp_read), Ok(mut unix_write)) = (tcp.try_clone(), unix.try_clone()) else {
        return;
    };
    thread::spawn(move || {
        let _ = io::copy(&mut tcp_read, &mut unix_write);
        let _ = unix_write.shutdown(Shutdown::Write);
    });
    let (mut unix_read, mut tcp_write) = (unix, tcp);
    let _ = io::copy(&mut unix_read, &mut tcp_write);
    let _ = tcp_write.shutdown(Shutdown::Write);
}

extern "C" fn remove_socket_dirs() {
    if let Ok(dirs) = SOCKET_DIRS.lock() {
        for dir in dirs.iter() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Starts the host side for a proxy at `proxy`: a Unix socket, private to this user, whose
/// connections go to the proxy. Returns the socket's path; it lives until this process exits.
pub(crate) fn start_host_side(proxy: SocketAddr) -> io::Result<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("stashbase-net-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir)?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    {
        let mut dirs = SOCKET_DIRS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if dirs.is_empty() {
            // SAFETY: registers a plain `extern "C"` function with no arguments.
            unsafe { libc::atexit(remove_socket_dirs) };
        }
        dirs.push(dir.clone());
    }
    let socket = dir.join("proxy.sock");
    let listener = UnixListener::bind(&socket)?;
    thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(unix) = connection else { continue };
            thread::spawn(move || {
                if let Ok(tcp) = TcpStream::connect(proxy) {
                    splice(tcp, unix);
                }
            });
        }
    });
    Ok(socket)
}

/// Inside the namespace: forwards each connection to `listener` to the host socket.
fn forward_to_socket(listener: TcpListener, socket: PathBuf) {
    thread::spawn(move || {
        for connection in listener.incoming() {
            let Ok(tcp) = connection else { continue };
            let socket = socket.clone();
            thread::spawn(move || {
                if let Ok(unix) = UnixStream::connect(&socket) {
                    splice(tcp, unix);
                }
            });
        }
    });
}

/// The arguments that run `command` behind the bridge, after the launcher's `--`.
pub(crate) fn bridge_command(
    socket: &Path,
    proxy: SocketAddr,
    command: &str,
) -> io::Result<Vec<String>> {
    let exe = std::env::current_exe()?;
    Ok(vec![
        exe.to_string_lossy().into_owned(),
        BRIDGE_ARG.to_owned(),
        socket.to_string_lossy().into_owned(),
        proxy.to_string(),
        "--".to_owned(),
        command.to_owned(),
    ])
}

/// Classic BPF and seccomp constants (linux/filter.h, linux/seccomp.h).
const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
const BPF_JGE_K: u16 = 0x35;
const BPF_RET_K: u16 = 0x06;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
/// Offsets in `struct seccomp_data`: syscall number, architecture, low half of the first arg.
const DATA_NR: u32 = 0;
const DATA_ARCH: u32 = 4;
const DATA_ARG0: u32 = 16;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;

/// The agent's seccomp filter: `socket` with `AF_UNIX` or `AF_VSOCK` and `io_uring_setup` fail
/// with EACCES, and so does every syscall made through another ABI (i386 `socketcall`, x32), which would
/// otherwise slip past the syscall numbers checked here.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn unix_socket_filter() -> Vec<libc::sock_filter> {
    let stmt = |code: u16, k: u32| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u16, k: u32, jt: u8, jf: u8| libc::sock_filter { code, jt, jf, k };
    let deny = SECCOMP_RET_ERRNO | libc::EACCES as u32;
    vec![
        /* 0 */ stmt(BPF_LD_W_ABS, DATA_ARCH),
        /* 1 */ jump(BPF_JEQ_K, AUDIT_ARCH, 0, 8), // foreign ABI: 10
        /* 2 */ stmt(BPF_LD_W_ABS, DATA_NR),
        /* 3 */ jump(BPF_JGE_K, 0x4000_0000, 6, 0), // x32 syscall numbers: 10
        /* 4 */ jump(BPF_JEQ_K, libc::SYS_io_uring_setup as u32, 5, 0), // 10
        /* 5 */ jump(BPF_JEQ_K, libc::SYS_socket as u32, 0, 3), // other syscalls: 9
        /* 6 */ stmt(BPF_LD_W_ABS, DATA_ARG0),
        /* 7 */ jump(BPF_JEQ_K, libc::AF_UNIX as u32, 2, 0), // 10
        /* 8 */ jump(BPF_JEQ_K, libc::AF_VSOCK as u32, 1, 0), // 10, else 9
        /* 9 */ stmt(BPF_RET_K, SECCOMP_RET_ALLOW),
        /* 10 */ stmt(BPF_RET_K, deny),
    ]
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn unix_socket_filter() -> Vec<libc::sock_filter> {
    Vec::new()
}

/// Installs `filter` on the calling thread (and what it execs). Only makes syscalls, so it is
/// safe between fork and exec.
fn install_filter(filter: &[libc::sock_filter]) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: filter.len() as libc::c_ushort,
        filter: filter.as_ptr().cast_mut(),
    };
    // SAFETY: plain prctl calls; `program` points into `filter`, alive for the call.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::prctl(
                libc::PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &program as *const libc::sock_fprog,
            ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Runs inside the namespace: listens on the proxy's address, forwards to the host socket,
/// runs the command and exits with its status.
pub(crate) fn run_bridge() -> ! {
    use std::os::unix::process::{CommandExt, ExitStatusExt};

    let args: Vec<String> = std::env::args().skip(2).collect();
    let fail = |message: String| -> ! {
        eprintln!("stashbase: network sandbox: {message}");
        std::process::exit(125);
    };
    // Same user as the agent: without this, the agent could ptrace the bridge (or write its
    // /proc/<pid>/mem) and make it connect anywhere the bridge can. Exec resets it for the agent.
    // SAFETY: a plain prctl call.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        fail(format!(
            "cannot protect the bridge: {}",
            io::Error::last_os_error()
        ));
    }
    let [socket, address, separator, command, rest @ ..] = args.as_slice() else {
        fail(format!(
            "usage: {BRIDGE_ARG} <socket> <address> -- <command> [args]"
        ));
    };
    if separator != "--" {
        fail("expected -- before the command".to_owned());
    }
    let address: SocketAddr = address
        .parse()
        .unwrap_or_else(|error| fail(format!("invalid proxy address {address}: {error}")));
    let listener = TcpListener::bind(address)
        .unwrap_or_else(|error| fail(format!("cannot listen on {address}: {error}")));
    forward_to_socket(listener, PathBuf::from(socket));
    let mut agent = std::process::Command::new(command);
    agent.args(rest);
    let filter = unix_socket_filter();
    if filter.is_empty() {
        fail("blocking Unix sockets is not supported on this CPU architecture; use the Docker sandbox backend".to_owned());
    }
    // SAFETY: the hook only makes prctl syscalls on memory allocated before the fork.
    unsafe { agent.pre_exec(move || install_filter(&filter)) };
    let status = agent
        .status()
        .unwrap_or_else(|error| fail(format!("cannot start {command}: {error}")));
    std::process::exit(
        status
            .code()
            .or_else(|| status.signal().map(|signal| 128 + signal))
            .unwrap_or(1),
    );
}

#[cfg(test)]
mod tests {
    /// Under the filter a child can't create a Unix or VM socket or an io_uring, but keeps TCP
    /// sockets and `socketpair`. Checked in a forked child, since a filter can't be removed.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn filter_refuses_unix_and_vm_sockets_and_io_uring_only() {
        let filter = super::unix_socket_filter();
        // SAFETY: the child only makes raw syscalls and then `_exit`s.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            let code = unsafe {
                let refused = |result: libc::c_long| {
                    result == -1 && *libc::__errno_location() == libc::EACCES
                };
                if super::install_filter(&filter).is_err() {
                    libc::_exit(10);
                }
                // Checked at once: without VM support this fails with another errno anyway.
                if !refused(libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0).into()) {
                    libc::_exit(15);
                }
                let unix = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) as libc::c_long;
                let uring = libc::syscall(libc::SYS_io_uring_setup, 1, std::ptr::null_mut::<u8>());
                let tcp = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                let mut pair = [0; 2];
                let socketpair =
                    libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr());
                if !refused(unix) {
                    11
                } else if !refused(uring) {
                    12
                } else if tcp < 0 {
                    13
                } else if socketpair != 0 {
                    14
                } else {
                    0
                }
            };
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert!(libc::WIFEXITED(status));
        let code = libc::WEXITSTATUS(status);
        assert_eq!(
            code, 0,
            "10: no filter, 11: unix allowed, 12: io_uring allowed, 13: tcp refused, 14: socketpair refused, 15: VM socket allowed"
        );
    }

    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    /// A connection to the address the agent sees reaches the proxy and comes back, through
    /// both halves of the bridge (namespace side, Unix socket, host side).
    #[test]
    fn bridge_carries_a_connection_to_the_proxy_and_back() {
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_address = proxy.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = proxy.accept().unwrap();
            let mut request = [0u8; 4];
            stream.read_exact(&mut request).unwrap();
            stream.write_all(b"pong").unwrap();
        });

        let socket = super::start_host_side(proxy_address).unwrap();
        let inside = TcpListener::bind("127.0.0.1:0").unwrap();
        let inside_address = inside.local_addr().unwrap();
        super::forward_to_socket(inside, socket.clone());

        let mut agent = TcpStream::connect(inside_address).unwrap();
        agent.write_all(b"ping").unwrap();
        let mut reply = [0u8; 4];
        agent.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");

        let dir = socket.parent().unwrap();
        assert!(dir.is_dir());
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
}
