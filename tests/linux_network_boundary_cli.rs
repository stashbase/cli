//! The network boundary of a native sandboxed run on Linux, end to end: the real binary's
//! bridge running inside `bwrap --unshare-net`, the way `agent run` starts an agent.
//!
//! Inside, a connection to the proxy's address must reach the proxy, and a direct connection
//! that skips the proxy (the bypass `curl --noproxy '*'` showed) must fail. Skips itself where
//! bubblewrap can't create a network namespace (not installed, or inside another sandbox).
#![cfg(target_os = "linux")]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::net::UnixListener,
    process::Command,
    thread,
};

const BIN: &str = env!("CARGO_BIN_EXE_stashbase");

fn bubblewrap() -> Option<&'static str> {
    ["bwrap", "bubblewrap"].into_iter().find(|name| {
        Command::new(name)
            .args(["--die-with-parent", "--unshare-net", "--ro-bind", "/", "/"])
            .args([
                "--proc",
                "/proc",
                "--dev-bind",
                "/dev",
                "/dev",
                "--",
                "/bin/true",
            ])
            .status()
            .is_ok_and(|status| status.success())
    })
}

#[test]
fn sandboxed_run_reaches_only_the_proxy() {
    let Some(bwrap) = bubblewrap() else {
        eprintln!("skipping: bubblewrap can't create a network namespace here");
        return;
    };
    if Command::new("bash").arg("-c").arg("true").status().is_err() {
        eprintln!("skipping: bash is not installed");
        return;
    }

    // A stand-in proxy on the host's loopback: answers "pong" to "ping".
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = proxy.local_addr().unwrap();
    thread::spawn(move || {
        for stream in proxy.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0u8; 4];
            if stream.read_exact(&mut request).is_ok() {
                let _ = stream.write_all(b"pong");
            }
        }
    });

    // The host half of the bridge, as `agent run` starts it: a Unix socket to the proxy.
    let dir = std::env::temp_dir().join(format!("stashbase-net-e2e-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("proxy.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    thread::spawn(move || {
        for unix in listener.incoming() {
            let Ok(mut unix) = unix else { continue };
            let Ok(mut tcp) = TcpStream::connect(proxy_address) else {
                continue;
            };
            let mut request = [0u8; 4];
            if unix.read_exact(&mut request).is_ok() && tcp.write_all(&request).is_ok() {
                let mut reply = [0u8; 4];
                if tcp.read_exact(&mut reply).is_ok() {
                    let _ = unix.write_all(&reply);
                }
            }
        }
    });

    // 10: the proxy didn't answer through the bridge. 11: a direct connection got out.
    // 12: the agent could open a Unix socket (docker.sock, the D-Bus bus, tmux are reachable
    // that way). 13: the agent sees the host's processes.
    let port = proxy_address.port();
    let probe = format!(
        "exec 3<>/dev/tcp/127.0.0.1/{port} || exit 10
         printf ping >&3
         read -r -n 4 reply <&3
         [ \"$reply\" = pong ] || exit 10
         if (exec 4<>/dev/tcp/1.1.1.1/80) 2>/dev/null; then exit 11; fi
         if command -v python3 >/dev/null; then
           python3 -c 'import socket; socket.socket(socket.AF_UNIX)' 2>/dev/null && exit 12
         fi
         [ \"$(ls /proc | grep -c '^[0-9]')\" -lt 10 ] || exit 13
         exit 0"
    );
    let output = Command::new(bwrap)
        .args(["--die-with-parent", "--unshare-net", "--unshare-pid"])
        .args(["--bind", "/", "/"])
        .args(["--proc", "/proc", "--dev-bind", "/dev", "/dev", "--"])
        .args([BIN, "__stashbase-net-bridge"])
        .arg(&socket)
        .arg(proxy_address.to_string())
        .args(["--", "bash", "-c", &probe])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    let stderr = String::from_utf8_lossy(&output.stderr);
    match output.status.code() {
        Some(0) => {}
        Some(10) => panic!("the proxy was not reachable through the bridge: {stderr}"),
        Some(11) => panic!("a direct connection bypassed the proxy: {stderr}"),
        Some(12) => panic!("the agent could open a Unix socket: {stderr}"),
        Some(13) => panic!("the agent sees the host's processes: {stderr}"),
        other => panic!("the sandboxed probe failed ({other:?}): {stderr}"),
    }
}
