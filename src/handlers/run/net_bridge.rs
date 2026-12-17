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

/// Runs inside the namespace: listens on the proxy's address, forwards to the host socket,
/// runs the command and exits with its status.
pub(crate) fn run_bridge() -> ! {
    use std::os::unix::process::ExitStatusExt;

    let args: Vec<String> = std::env::args().skip(2).collect();
    let fail = |message: String| -> ! {
        eprintln!("stashbase: network sandbox: {message}");
        std::process::exit(125);
    };
    let [socket, address, separator, command, rest @ ..] = args.as_slice() else {
        fail("usage: __stashbase-net-bridge <socket> <address> -- <command> [args]".to_owned());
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
    let status = std::process::Command::new(command)
        .args(rest)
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
