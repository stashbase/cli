use std::path::{Path, PathBuf};

pub(crate) fn docker_binary_available() -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join("docker").is_file()))
}

/// Checks whether the Docker daemon is reachable, returning its reported
/// server version on success (used by `agent docker doctor` to show what
/// version is actually running, not just that a check passed).
pub(crate) fn docker_daemon_version() -> Result<String, String> {
    let output = std::process::Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
        .map_err(|error| format!("failed to run `docker info`: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

/// Checks whether the Docker sandbox backend can run here. Returns `None`
/// when Docker is installed and the daemon is reachable, `Some(message)`
/// otherwise. Callers must fail the run closed on `Some` — never fall back
/// to an unsandboxed execution path.
pub(crate) fn docker_enforcement_error() -> Option<String> {
    if !docker_binary_available() {
        return Some(
            "the Docker sandbox backend requires the `docker` CLI to be installed and on PATH"
                .to_owned(),
        );
    }
    match docker_daemon_version() {
        Ok(_) => None,
        Err(detail) => Some(format!(
            "the Docker sandbox backend requires a reachable Docker daemon: {detail}"
        )),
    }
}

/// Named after the run's own session id (the same `ags_...` id shown in
/// "Agent session"/"Audit session" and used for the audit log filename) so
/// a stray container or network left behind after a crash can be traced
/// back to the session that created it, instead of an unrelated random
/// UUID. Falls back to a fresh UUID only when no session id is available
/// (e.g. audit logging disabled and no local session guard, which
/// shouldn't happen in practice for either the local or remote run paths).
fn generate_run_network_name(session_id: Option<&str>) -> String {
    let suffix = session_id
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    format!("stashbase-agent-run-{suffix}")
}

#[derive(Debug, Clone)]
pub(crate) struct DockerRunNetwork {
    pub name: String,
    pub gateway_ip: String,
}

fn extract_gateway_from_inspect(json: &str) -> Result<String, String> {
    let parsed: serde_json::Value = serde_json::from_str(json)
        .map_err(|error| format!("invalid `docker network inspect` output: {error}"))?;
    parsed
        .get(0)
        .and_then(|network| network.get("IPAM"))
        .and_then(|ipam| ipam.get("Config"))
        .and_then(|config| config.get(0))
        .and_then(|entry| entry.get("Gateway"))
        .and_then(|gateway| gateway.as_str())
        .map(|gateway| gateway.to_owned())
        .ok_or_else(|| "`docker network inspect` did not report a gateway address".to_owned())
}

/// Creates a fresh, isolated Docker bridge network for one `agent run`
/// invocation. The credential proxy binds to the returned gateway address
/// so only the container attached to this network can reach it.
///
/// On native Linux this network is created `--internal`: Docker drops the
/// outbound NAT/masquerade rule that would otherwise let the container
/// reach the wider internet or LAN directly, while containers can still
/// reach the network's own gateway address (a directly-attached bridge
/// interface, not a routed hop) — so the proxy stays reachable. A plain
/// `--driver bridge` network without this flag gives the container full
/// internet/LAN egress no different from running on the host's own
/// network, which would defeat the point of a Docker-specific backend.
///
/// `--internal` is Linux-only here because it also blocks the
/// `host.docker.internal` route Docker Desktop (macOS/Windows) uses to let
/// a container reach the host proxy at all (see `proxy_bind_host`) — on
/// Desktop this backend currently cannot offer kernel-enforced network
/// containment beyond what `HTTPS_PROXY`/`HTTP_PROXY` convention already
/// gives the native backend, and `docs/agent-profiles.md` says so.
fn network_create_args(name: &str) -> Vec<String> {
    let mut args = vec![
        "network".to_owned(),
        "create".to_owned(),
        "--driver".to_owned(),
        "bridge".to_owned(),
    ];
    if cfg!(target_os = "linux") {
        args.push("--internal".to_owned());
    }
    args.push(name.to_owned());
    args
}

pub(crate) fn create_run_network(session_id: Option<&str>) -> Result<DockerRunNetwork, String> {
    let name = generate_run_network_name(session_id);
    let create = std::process::Command::new("docker")
        .args(network_create_args(&name))
        .output()
        .map_err(|error| format!("failed to run `docker network create`: {error}"))?;
    if !create.status.success() {
        return Err(String::from_utf8_lossy(&create.stderr).trim().to_owned());
    }
    let inspect = std::process::Command::new("docker")
        .args(["network", "inspect", &name])
        .output()
        .map_err(|error| format!("failed to run `docker network inspect`: {error}"))?;
    if !inspect.status.success() {
        let _ = remove_run_network(&DockerRunNetwork {
            name: name.clone(),
            gateway_ip: String::new(),
        });
        return Err(String::from_utf8_lossy(&inspect.stderr).trim().to_owned());
    }
    let gateway_ip = extract_gateway_from_inspect(&String::from_utf8_lossy(&inspect.stdout))
        .inspect_err(|_| {
            let _ = remove_run_network(&DockerRunNetwork {
                name: name.clone(),
                gateway_ip: String::new(),
            });
        })?;
    Ok(DockerRunNetwork { name, gateway_ip })
}

/// Name of the short-lived helper container that holds the network
/// namespace the agent container joins (see `start_netns_holder`).
/// Deterministic from the network name so no extra state needs to be
/// threaded through the run — every caller that needs it (starting it,
/// joining it, tearing it down) can derive it the same way.
fn netns_holder_name(network: &DockerRunNetwork) -> String {
    format!("{}-netns-holder", network.name)
}

fn parse_proxy_host_port(
    env_vars: &std::collections::HashMap<String, String>,
) -> Option<(String, String)> {
    let proxy_url = env_vars
        .get("HTTPS_PROXY")
        .or_else(|| env_vars.get("HTTP_PROXY"))?;
    let hostport = proxy_url.split("://").nth(1)?;
    let host = hostport.split(&[':', '/'][..]).next()?;
    let port = hostport.split(':').nth(1)?.split('/').next()?;
    Some((host.to_owned(), port.to_owned()))
}

/// Starts a short-lived helper container attached to `network` that holds
/// `CAP_NET_ADMIN` just long enough to install one `iptables` rule
/// (default-DROP outbound, exceptions only for loopback and the
/// credential proxy's specific address/port), then blocks forever holding
/// the network namespace open. The actual agent container later joins this
/// exact namespace via `--network container:<holder>` (see
/// `docker_run_command`) with zero added capabilities of its own — network
/// namespace rules are shared by anything attached to that namespace, but
/// the *capability* to modify them is not, so the agent process can use
/// the firewall but never touch it.
///
/// This exists because `setpriv`/capability-bounding-set tricks to strip
/// `NET_ADMIN` from the agent container itself after setup turned out not
/// to work on Docker Desktop: granting the container `CAP_SETPCAP` (needed
/// to modify its own bounding set at all) is silently zeroed out there —
/// confirmed directly, not assumed. Splitting privileged setup into a
/// separate container sidesteps that limitation entirely: the agent
/// container never needs `CAP_SETPCAP`, `CAP_NET_ADMIN`, or root, on any
/// platform.
///
/// Returns the proxy's resolved IP address when a proxy was configured, so
/// the caller can point the agent container directly at that IP instead of
/// a hostname — the agent joins this namespace via
/// `--network container:<holder>`, which is incompatible with `--add-host`
/// (Docker rejects the combination outright), so the agent container has
/// no way to resolve `host.docker.internal` itself. Using the
/// already-resolved IP sidesteps needing DNS/hosts resolution in the agent
/// container at all.
pub(crate) fn start_netns_holder(
    network: &DockerRunNetwork,
    proxy_env_vars: &std::collections::HashMap<String, String>,
) -> Result<Option<String>, String> {
    let holder_name = netns_holder_name(network);
    let start = std::process::Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &holder_name,
            "--network",
            &network.name,
            "--add-host",
            "host.docker.internal:host-gateway",
            // Docker's embedded DNS resolver (127.0.0.11) forwards
            // unresolved lookups to a real upstream server on the host
            // side — outside this container's own network namespace
            // entirely, so no iptables OUTPUT rule inside the container can
            // ever see or block that traffic (confirmed directly: even
            // with a default-DROP policy and no ACCEPT rule for port 53 at
            // all, a lookup for an arbitrary external hostname still
            // succeeded). That's a live data-exfiltration channel — an
            // agent can encode secrets in a query name to a
            // domain it controls and have Docker itself relay it out.
            // Pointing the resolver's upstream at a blackhole address
            // closes it: local lookups (`host.docker.internal` via the
            // `--add-host` above) still work since those resolve from
            // `/etc/hosts`, never touching the upstream forwarder at all.
            // The agent joins this container's network namespace and
            // inherits this same DNS config — it doesn't need real DNS
            // either, since its proxy address is already a resolved raw IP
            // (see `rewrite_proxy_urls_for_container`).
            "--dns",
            "0.0.0.0",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_ADMIN",
            "--security-opt",
            "no-new-privileges",
            DEFAULT_SANDBOX_IMAGE,
            "sleep",
            "infinity",
        ])
        .output()
        .map_err(|error| {
            format!("failed to run `docker run` for the network namespace holder: {error}")
        })?;
    if !start.status.success() {
        return Err(String::from_utf8_lossy(&start.stderr).trim().to_owned());
    }

    let Some((proxy_host, proxy_port)) = parse_proxy_host_port(proxy_env_vars) else {
        // No proxy configured for this run — leave the holder's network
        // namespace at Docker's default (unrestricted) rather than
        // guessing at a policy. The Docker backend always runs with the
        // proxy in practice; this is a defensive fallback, not the normal
        // path.
        return Ok(None);
    };
    let setup_script = format!(
        "set -e\n\
         proxy_ip=$(getent hosts '{proxy_host}' 2>/dev/null | awk '{{print $1}}' | head -1)\n\
         if [ -z \"$proxy_ip\" ]; then proxy_ip='{proxy_host}'; fi\n\
         iptables -P OUTPUT DROP\n\
         iptables -A OUTPUT -o lo -j ACCEPT\n\
         iptables -A OUTPUT -d \"$proxy_ip\" -p tcp --dport '{proxy_port}' -j ACCEPT\n\
         \n\
         # Verify the rule actually took effect before trusting it, rather\n\
         # than assuming `iptables` exiting 0 means the running kernel\n\
         # honored it (inspired by Anthropic's own Claude Code devcontainer\n\
         # firewall script, which does the same kind of self-check). A\n\
         # known-arbitrary host must be unreachable, and the proxy itself\n\
         # must still be reachable — either failing means this run is not\n\
         # actually contained and must not proceed.\n\
         set +e\n\
         # 192.0.2.1 is TEST-NET-1 (RFC 5737) — reserved for documentation\n\
         # and testing, never routed on the real internet. Used here purely\n\
         # as an arbitrary destination the firewall must never let through,\n\
         # deliberately not a live third party's real IP (e.g. a public DNS\n\
         # resolver), so this check's correctness never depends on what\n\
         # that company's infrastructure happens to be doing right now.\n\
         #\n\
         # DROP (vs. REJECT) means a blocked connection gets no response at\n\
         # all, so this waits out its own timeout on the success path (the\n\
         # firewall is working) — that wait is pure per-run startup latency,\n\
         # so keep it as short as still reliably catches a real leak. A SYN\n\
         # to a genuinely reachable host resolves in low tens of ms even over\n\
         # the public internet, let alone from a container's own network\n\
         # stack, so 300ms leaves ample margin above any real response time\n\
         # while capping the wasted wait on the (expected) blocked outcome.\n\
         curl -s -m 0.3 -o /dev/null 'http://192.0.2.1/'\n\
         arbitrary_reachable=$?\n\
         curl -s -m 3 -o /dev/null \"http://$proxy_ip:{proxy_port}/\"\n\
         proxy_reachable=$?\n\
         set -e\n\
         \n\
         if [ \"$arbitrary_reachable\" -eq 0 ]; then\n\
             echo 'firewall verification failed: an arbitrary external host was reachable' >&2\n\
             exit 1\n\
         fi\n\
         # curl exit 7 = couldn't connect, 28 = timeout — both mean the\n\
         # proxy's own ACCEPT rule didn't take effect. Any other non-zero\n\
         # exit (e.g. a protocol complaint about a non-HTTP response from\n\
         # the forward-proxy port) still proves the TCP connection itself\n\
         # succeeded, which is all this check needs.\n\
         if [ \"$proxy_reachable\" -eq 7 ] || [ \"$proxy_reachable\" -eq 28 ]; then\n\
             echo \"firewall verification failed: proxy unreachable (curl exit $proxy_reachable)\" >&2\n\
             exit 1\n\
         fi\n\
         \n\
         echo \"$proxy_ip\"\n"
    );
    // `docker exec` immediately after `docker run -d` can race the
    // container's own network setup (DNS in particular isn't always ready
    // the instant the process starts) — retry briefly rather than treat a
    // transient race as a hard failure.
    let mut last_error = String::new();
    for attempt in 0..5 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        let setup = std::process::Command::new("docker")
            .args(["exec", &holder_name, "sh", "-c", &setup_script])
            .output()
            .map_err(|error| {
                format!("failed to run the network namespace holder's firewall setup: {error}")
            })?;
        if setup.status.success() {
            let resolved_ip = String::from_utf8_lossy(&setup.stdout).trim().to_owned();
            return Ok(Some(resolved_ip));
        }
        last_error = String::from_utf8_lossy(&setup.stderr).trim().to_owned();
    }
    stop_container_if_running(&holder_name);
    Err(last_error)
}

/// Stops and removes the container for this run, if it's still around. The
/// agent container shares its name with the network (`docker_run_command`
/// passes `--name network.name`), so no separate identifier needs to be
/// tracked; the holder's name is derived the same deterministic way (see
/// `netns_holder_name`). Best-effort: a container that already exited and
/// self-removed (the common case — both containers run with `--rm`) has
/// nothing to stop, which is not an error.
///
/// Uses `docker rm -f` rather than `docker stop`: both containers run with
/// `--rm`, so `stop` alone only *starts* the daemon's asynchronous
/// self-removal — it does not wait for the container to actually be gone,
/// which left a real race where `docker network rm` (called right after)
/// could still see the container's endpoint as attached and fail with
/// "has active endpoints". `rm -f` stops and removes synchronously in one
/// call, so by the time this returns the container and its network
/// attachment are actually gone.
fn stop_container_if_running(name: &str) {
    let _ = std::process::Command::new("docker")
        .args(["rm", "-f", name])
        .output();
}

/// Force-disconnects a container from a network, ignoring errors (the
/// common case is the container is already gone, in which case there's
/// nothing to disconnect).
fn force_disconnect(network_name: &str, container_name: &str) {
    let _ = std::process::Command::new("docker")
        .args(["network", "disconnect", "-f", network_name, container_name])
        .output();
}

/// Removes a per-run network created by `create_run_network`. Best-effort
/// overall: failure here should not mask the underlying run's exit status
/// — callers should log and continue.
///
/// Both the agent and holder containers are stopped/removed first (see
/// `stop_container_if_running`), and the disconnect+remove sequence is
/// retried a few times with a short delay — confirmed necessary, not just
/// defensive: this Docker setup was observed leaving a network's own
/// bookkeeping pointing at a holder container's endpoint as still "active"
/// immediately after that container was already fully removed (`docker
/// inspect` on it returned "no such object"), causing both a bare `docker
/// network rm` *and* an immediate `disconnect` + `rm` attempt right after
/// removal to fail with "has active endpoints" — the same disconnect+rm
/// sequence reliably succeeds once retried a moment later, once the
/// daemon's own bookkeeping has caught up with the removal it already
/// performed.
pub(crate) fn remove_run_network(network: &DockerRunNetwork) -> Result<(), String> {
    remove_mcp_server_containers(network);
    let _ = std::fs::remove_file(mcp_broker_file(network));
    stop_container_if_running(&network.name);
    stop_container_if_running(&netns_holder_name(network));

    let mut last_error = String::new();
    for attempt in 0..10 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        force_disconnect(&network.name, &network.name);
        force_disconnect(&network.name, &netns_holder_name(network));
        let output = std::process::Command::new("docker")
            .args(["network", "rm", &network.name])
            .output()
            .map_err(|error| format!("failed to run `docker network rm`: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        last_error = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    }
    Err(last_error)
}

/// Prefix shared by every per-run Docker network this backend creates —
/// used both to name new networks and to find existing ones left behind by
/// a run that didn't tear down cleanly (a crash or `SIGKILL` of the
/// `stashbase` process itself, which no normal exit path — including
/// Ctrl+C — leaves behind).
const RUN_NETWORK_NAME_PREFIX: &str = "stashbase-agent-run-";

/// A per-run Docker network still present on this machine, found by name
/// rather than tracked in memory (this process may not be the one that
/// created it) — see `list_run_networks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExistingRunNetwork {
    pub name: String,
    /// The session id embedded in the network's name (`ags_...`), or
    /// `None` for the pre-session-naming fallback (a bare UUID) — see
    /// `generate_run_network_name`.
    pub session_id: Option<String>,
    /// Creation timestamp as UTC RFC 3339 (see `format_utc`), or empty when
    /// `docker network inspect` couldn't report it.
    pub created_at: String,
}

/// Lists every Docker network this backend has ever created that still
/// exists, regardless of which process (or machine session) created it.
/// Used by `agent docker cleanup` to find networks a crashed run left
/// behind; deliberately does not attempt to guess which ones are still
/// legitimately in use by a live run elsewhere — that judgment is left to
/// the caller (comparing against locally tracked sessions, prompting the
/// user, etc.), since this function has no way to know about a live
/// *remote* run's session at all.
pub(crate) fn list_run_networks() -> Result<Vec<ExistingRunNetwork>, String> {
    let list = std::process::Command::new("docker")
        .args([
            "network",
            "ls",
            "--filter",
            &format!("name={RUN_NETWORK_NAME_PREFIX}"),
            "--format",
            "{{.Name}}",
        ])
        .output()
        .map_err(|error| format!("failed to run `docker network ls`: {error}"))?;
    if !list.status.success() {
        return Err(String::from_utf8_lossy(&list.stderr).trim().to_owned());
    }
    String::from_utf8_lossy(&list.stdout)
        .lines()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        // `docker network ls --filter name=X` matches X anywhere in the
        // name, not just as a prefix — filter again to be exact.
        .filter(|name| name.starts_with(RUN_NETWORK_NAME_PREFIX))
        .map(|name| {
            let inspect = std::process::Command::new("docker")
                .args(["network", "inspect", name, "--format", "{{.Created}}"])
                .output()
                .map_err(|error| format!("failed to run `docker network inspect`: {error}"))?;
            let created_at = if inspect.status.success() {
                normalize_network_created_at(&String::from_utf8_lossy(&inspect.stdout))
            } else {
                // The network could have been removed between the `ls` and
                // this `inspect` (e.g. a concurrent run finishing normally)
                // — report it as unknown rather than failing the whole
                // listing over a race that isn't this caller's problem.
                String::new()
            };
            let session_id = name
                .strip_prefix(RUN_NETWORK_NAME_PREFIX)
                .filter(|id| !id.is_empty())
                .map(str::to_owned);
            Ok(ExistingRunNetwork {
                name: name.to_owned(),
                session_id,
                created_at,
            })
        })
        .collect()
}

/// The host address the credential proxy should bind to for this Docker
/// run. On Docker Desktop (macOS/Windows), containers run inside a VM and
/// cannot reach a per-run bridge network's gateway address from the host
/// side — the host process cannot even bind to it (`docker network
/// inspect`'s gateway is only routable inside the Desktop VM). Loopback
/// plus the `host.docker.internal` hostname (which Docker Desktop resolves
/// back to the host) is the supported bridge there. On native Linux
/// Docker, the bridge network's gateway is a real host interface, so
/// binding to it directly keeps the proxy reachable only from this run's
/// isolated network rather than every interface on the host.
pub(crate) fn proxy_bind_host(network: &DockerRunNetwork) -> String {
    if cfg!(target_os = "macos") || cfg!(target_os = "windows") {
        "127.0.0.1".to_owned()
    } else {
        network.gateway_ip.clone()
    }
}

/// The host the *container* should use to reach the proxy bound via
/// `proxy_bind_host`. See that function's doc comment for why this differs
/// by platform.
pub(crate) fn proxy_container_host(network: &DockerRunNetwork) -> String {
    if cfg!(target_os = "macos") || cfg!(target_os = "windows") {
        "host.docker.internal".to_owned()
    } else {
        network.gateway_ip.clone()
    }
}

/// Env vars whose value is a `http://<bind-host>:<port>[/path]` proxy URL
/// that the container needs to reach at a different host than the proxy
/// actually bound to (see `proxy_bind_host`'s doc comment).
const PROXY_URL_ENV_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    crate::api::dependencies::HOOK_BROKER_URL_ENV,
    crate::handlers::run::proxy::SCAN_BROKER_URL_ENV,
    crate::handlers::run::proxy::AGENT_HOOK_URL_ENV,
];

/// Rewrites the proxy's child-process env vars so the container reaches the
/// proxy at `container_host` instead of whatever host the proxy actually
/// bound to (`bind_host`) — the two differ on Docker Desktop. Only known
/// proxy-URL keys are rewritten; opaque secret placeholders are left
/// untouched even if they happen to contain the bind host as a substring.
pub(crate) fn rewrite_proxy_urls_for_container(
    env_vars: &std::collections::HashMap<String, String>,
    bind_host: &str,
    container_host: &str,
) -> std::collections::HashMap<String, String> {
    if bind_host == container_host {
        return env_vars.clone();
    }
    env_vars
        .iter()
        .map(|(key, value)| {
            if PROXY_URL_ENV_KEYS.contains(&key.as_str()) {
                (key.clone(), value.replacen(bind_host, container_host, 1))
            } else {
                (key.clone(), value.clone())
            }
        })
        .collect()
}

pub(crate) const DEFAULT_SANDBOX_IMAGE: &str = "stashbase/agent-sandbox:latest";

/// Named Docker volume holding the sandboxed agent's persistent home
/// directory (login state, config) across runs. Shared by every profile
/// and every run on this machine — see `docker_run_command`'s doc comment.
const PERSISTENT_HOME_VOLUME: &str = "stashbase-agent-home";

/// The container-side path `PERSISTENT_HOME_VOLUME` is mounted at, and the
/// `HOME` the sandboxed process runs with. Fixed rather than derived from
/// the host's own home directory: on Linux the container may run under an
/// arbitrary `--user uid:gid` with no passwd entry, so there's no
/// meaningful host-equivalent path to mirror.
const CONTAINER_HOME: &str = "/home/agent";

/// The default sandbox image's Dockerfile, embedded at compile time so an
/// installed `stashbase` binary can build the image itself without needing
/// this source repository on disk or a registry to pull from (neither
/// exists yet for this image).
const SANDBOX_DOCKERFILE: &str = include_str!("../../../docker/agent-sandbox/Dockerfile");

/// Where the agent container's image comes from for a given run. The
/// network-namespace holder (privileged, holds `NET_ADMIN`) always uses
/// `DEFAULT_SANDBOX_IMAGE` regardless of this choice — a custom image must
/// never run with elevated capabilities, only the unprivileged agent
/// container it's paired with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AgentImageSource {
    /// The built-in image, built from the embedded Dockerfile.
    Default,
    /// A pre-built image reference the caller is responsible for (`docker
    /// run` pulls it automatically if not already present locally).
    Image(String),
    /// A local Dockerfile to build. Tagged deterministically from its
    /// canonicalized path so repeated runs reuse the same build instead of
    /// rebuilding every time.
    Dockerfile(PathBuf),
}

impl AgentImageSource {
    /// Resolves an `AgentSandboxProfile`'s `image`/`dockerfile` fields (the
    /// two are mutually exclusive — enforced separately at profile
    /// validation time) into a concrete image source.
    pub(crate) fn from_profile(image: Option<&str>, dockerfile: Option<&str>) -> AgentImageSource {
        if let Some(image) = image {
            AgentImageSource::Image(image.to_owned())
        } else if let Some(dockerfile) = dockerfile {
            AgentImageSource::Dockerfile(PathBuf::from(dockerfile))
        } else {
            AgentImageSource::Default
        }
    }

    /// The tag this source's image is built/referenced under. Only
    /// meaningful for `Default`/`Dockerfile` (build targets); `Image`
    /// already names its own reference directly.
    fn build_tag(&self) -> Option<String> {
        match self {
            AgentImageSource::Default => Some(DEFAULT_SANDBOX_IMAGE.to_owned()),
            AgentImageSource::Dockerfile(path) => {
                use sha2::{Digest, Sha256};
                let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.clone());
                let digest = Sha256::digest(canonical.to_string_lossy().as_bytes());
                Some(format!(
                    "stashbase/agent-sandbox-custom:{}",
                    &hex::encode(digest)[..16]
                ))
            }
            AgentImageSource::Image(_) => None,
        }
    }

    /// The image reference `docker run` should use for the agent container.
    pub(crate) fn image_tag(&self) -> String {
        match self {
            AgentImageSource::Image(reference) => reference.clone(),
            AgentImageSource::Default | AgentImageSource::Dockerfile(_) => self
                .build_tag()
                .expect("build_tag is Some for Default and Dockerfile variants"),
        }
    }
}

/// Whether this image source's image already exists locally. A plain
/// `Image` reference is always reported as "available" — `docker run` pulls
/// it automatically if missing, the same as any ordinary `docker run
/// <image>` invocation, so there's nothing for `stashbase` itself to build.
pub(crate) fn sandbox_image_exists(source: &AgentImageSource) -> bool {
    if matches!(source, AgentImageSource::Image(_)) {
        return true;
    }
    std::process::Command::new("docker")
        .args(["image", "inspect", &source.image_tag()])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

/// How old the default image may get before `agent run` suggests
/// rebuilding it. The image pins Claude Code and Codex (their in-app
/// updaters are disabled), and both ship new versions every few days, so
/// without a nudge an image silently falls weeks behind.
pub(crate) const STALE_IMAGE_AFTER_DAYS: i64 = 14;

/// When the local image for `source` was built, or `None` if it isn't
/// built (or `docker` can't say). Not meaningful for a plain image
/// reference, which `docker run` pulls on demand.
/// Turns `docker network inspect --format '{{.Created}}'` output into a UTC
/// RFC 3339 timestamp, keeping the raw value if it doesn't parse.
fn normalize_network_created_at(output: &str) -> String {
    let raw = output.trim().trim_matches('"');
    crate::utils::human_datetime::display_utc_timestamp(raw)
}

pub(crate) fn sandbox_image_created_at(
    source: &AgentImageSource,
) -> Option<chrono::DateTime<chrono::Utc>> {
    let output = std::process::Command::new("docker")
        .args([
            "image",
            "inspect",
            "--format",
            "{{.Created}}",
            &source.image_tag(),
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    chrono::DateTime::parse_from_rfc3339(String::from_utf8_lossy(&output.stdout).trim())
        .ok()
        .map(|created_at| created_at.with_timezone(&chrono::Utc))
}

/// Whole days between `created_at` and `now` as a short phrase.
pub(crate) fn format_image_age(
    created_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    match (now - created_at).num_days() {
        days if days <= 0 => "today".to_owned(),
        1 => "1 day ago".to_owned(),
        days => format!("{days} days ago"),
    }
}

/// The nudge `agent run` prints when the default image is older than
/// `STALE_IMAGE_AFTER_DAYS`, or `None` while it's still fresh.
pub(crate) fn stale_default_image_hint(
    created_at: chrono::DateTime<chrono::Utc>,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<String> {
    ((now - created_at).num_days() > STALE_IMAGE_AFTER_DAYS).then(|| {
        format!(
            "The Docker sandbox image was built {}; run `stashbase agent docker build --force` to update Claude Code and Codex.",
            format_image_age(created_at, now)
        )
    })
}

/// Claude Code and Codex versions baked into an image; a field is `None`
/// when that CLI is missing or its `--version` output wasn't recognized.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct AgentCliVersions {
    pub claude: Option<String>,
    pub codex: Option<String>,
}

/// Reads the agent CLI versions installed in `source`'s image by running
/// their `--version` in a throwaway, network-less container. Costs a
/// container start, so it's for diagnostics (`agent docker doctor`), not
/// the `agent run` hot path.
pub(crate) fn sandbox_image_agent_versions(source: &AgentImageSource) -> AgentCliVersions {
    std::process::Command::new("docker")
        .args(["run", "--rm", "--network", "none", &source.image_tag()])
        .args(["sh", "-c", "claude --version; codex --version"])
        .output()
        .map(|output| parse_agent_cli_versions(&String::from_utf8_lossy(&output.stdout)))
        .unwrap_or_default()
}

/// Parses `claude --version` (`2.1.295 (Claude Code)`) and
/// `codex --version` (`codex-cli 0.162.0`) output.
fn parse_agent_cli_versions(output: &str) -> AgentCliVersions {
    let mut versions = AgentCliVersions::default();
    for line in output.lines().map(str::trim) {
        if line.ends_with("(Claude Code)") {
            versions.claude = line.split_whitespace().next().map(str::to_owned);
        } else if let Some(version) = line.strip_prefix("codex-cli ") {
            versions.codex = Some(version.trim().to_owned());
        }
    }
    versions
}

/// Reads a file at `relative_path` (relative to `CONTAINER_HOME`) out of the
/// persistent home volume — the same volume `docker_run_command` mounts as
/// the sandboxed agent's `HOME` — without starting a full agent run. Used to
/// inspect config (e.g. Codex's `~/.codex/config.toml`) as it actually exists
/// *inside* the sandbox, which the docker backend's named volume keeps
/// entirely separate from the host's own home directory. Returns `None` if
/// the volume, the file, or `docker` itself isn't available; this is a
/// best-effort read, not something a run should fail over.
pub(crate) fn read_persistent_home_file(image: &str, relative_path: &str) -> Option<String> {
    let container_path = format!("{CONTAINER_HOME}/{relative_path}");
    let output = std::process::Command::new("docker")
        .args([
            "run",
            "--rm",
            "-v",
            &format!("{PERSISTENT_HOME_VOLUME}:{CONTAINER_HOME}:ro"),
            "--entrypoint",
            "cat",
            image,
            &container_path,
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// Builds the `docker run` args for `agent docker shell`: an interactive
/// admin shell in `image` with the persistent home volume mounted exactly
/// as agent runs mount it. Deliberately none of a run's sandboxing (no
/// per-run network/firewall, no working-directory mount) — it's for
/// maintaining the shared home (logins, config, tools installed under
/// $HOME), not for doing work. Runs as the same user agent runs do unless
/// `as_root`, so files it creates in the volume stay writable for them.
pub(crate) fn docker_shell_command_args(
    image: &str,
    as_root: bool,
    stdin_is_terminal: bool,
) -> Vec<String> {
    let mut args = vec!["run".to_owned(), "--rm".to_owned(), "-i".to_owned()];
    if stdin_is_terminal {
        args.push("-t".to_owned());
    }
    args.push("--init".to_owned());
    if !as_root {
        args.extend(docker_run_user_flag_args());
    }
    args.extend([
        "-v".to_owned(),
        format!("{PERSISTENT_HOME_VOLUME}:{CONTAINER_HOME}"),
        "-e".to_owned(),
        format!("HOME={CONTAINER_HOME}"),
        "-e".to_owned(),
        "STASHBASE_SANDBOX=1".to_owned(),
        "-w".to_owned(),
        CONTAINER_HOME.to_owned(),
        "--entrypoint".to_owned(),
        "bash".to_owned(),
        image.to_owned(),
    ]);
    args
}

/// Builds the image for `source` (`Default` or `Dockerfile` only — `Image`
/// has nothing to build and is rejected). Writes the Dockerfile to a
/// temporary build context directory (Docker needs a real directory to
/// build from, not stdin, so the CA-mount-style "just pass a string"
/// approach doesn't apply here) and cleans that directory up afterward
/// regardless of build outcome.
///
/// `docker build`'s own output (BuildKit's per-step progress, including
/// download/install progress for the apt and npm layers) is inherited
/// straight through to this process's stdout/stderr rather than captured —
/// the build can take a minute or more on first run (Node.js, npm
/// packages), and a silent hang would look broken. This does mean a
/// failure's error message comes from the already-visible build output,
/// not a captured string.
///
/// `refresh` (`agent docker build --force`) makes the rebuild pick up new
/// upstream content rather than replaying Docker's layer cache, which keys
/// a `RUN` step on its command text — not on what that command would fetch
/// today — so a plain rebuild would reuse the old Claude Code/Codex
/// binaries forever. See `docker_build_args`.
pub(crate) fn build_sandbox_image(source: &AgentImageSource, refresh: bool) -> Result<(), String> {
    let tag = source
        .build_tag()
        .ok_or_else(|| "a custom image reference has nothing to build".to_owned())?;
    let build_dir =
        std::env::temp_dir().join(format!("stashbase-agent-sandbox-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&build_dir)
        .map_err(|error| format!("failed to create a temporary build directory: {error}"))?;
    let build_result = match source {
        AgentImageSource::Default => {
            std::fs::write(build_dir.join("Dockerfile"), SANDBOX_DOCKERFILE)
                .map_err(|error| format!("failed to write the embedded Dockerfile: {error}"))
                .map(|()| build_dir.clone())
        }
        AgentImageSource::Dockerfile(path) => {
            let contents = std::fs::read_to_string(path)
                .map_err(|error| format!("failed to read {}: {error}", path.display()));
            contents.and_then(|contents| {
                std::fs::write(build_dir.join("Dockerfile"), contents)
                    .map_err(|error| {
                        format!("failed to copy the Dockerfile into the build context: {error}")
                    })
                    .map(|()| build_dir.clone())
            })
        }
        AgentImageSource::Image(_) => unreachable!("checked by build_tag above"),
    }
    .and_then(|build_dir| {
        std::process::Command::new("docker")
            .args(docker_build_args(source, &tag, refresh))
            .arg(&build_dir)
            .status()
            .map_err(|error| format!("failed to run `docker build`: {error}"))
    })
    .and_then(|status| {
        if status.success() {
            Ok(())
        } else {
            Err("`docker build` failed; see the build output above for details".to_owned())
        }
    });
    let _ = std::fs::remove_dir_all(&build_dir);
    build_result
}

/// Name of the build arg declared just above the embedded Dockerfile's
/// Claude Code/Codex install step.
const AGENT_CLI_CACHEBUST_ARG: &str = "AGENT_CLI_CACHEBUST";

/// `docker build` args (minus the context directory). With `refresh`:
/// `--pull` re-resolves the base image, so OS security patches land; and,
/// for the default image only, a fresh `AGENT_CLI_CACHEBUST` value
/// invalidates the cache from the agent-CLI install step onward, so
/// Claude Code and Codex are reinstalled at their latest versions while
/// the slow apt layer above it stays cached (unless `--pull` brought a new
/// base image, which rebuilds everything anyway). A custom Dockerfile
/// doesn't declare that arg, so it isn't passed there.
fn docker_build_args(source: &AgentImageSource, tag: &str, refresh: bool) -> Vec<String> {
    let mut args = vec!["build".to_owned(), "-t".to_owned(), tag.to_owned()];
    if refresh {
        args.push("--pull".to_owned());
        if matches!(source, AgentImageSource::Default) {
            args.push("--build-arg".to_owned());
            args.push(format!(
                "{AGENT_CLI_CACHEBUST_ARG}={}",
                uuid::Uuid::new_v4()
            ));
        }
    }
    args
}

/// `--user uid:gid` args for the agent container, Linux only: Docker
/// Desktop already maps container-root writes on a bind mount back to the
/// host user transparently; native Linux does not, so without this every
/// file the agent creates in the mounted project directory would end up
/// root-owned.
///
/// Split into two `#[cfg]`-gated functions rather than one function with a
/// runtime `if cfg!(target_os = "linux")` check: `cfg!()` is a runtime
/// boolean, not conditional compilation, so code behind it still has to
/// *compile* on every target — and `libc::getuid`/`getgid` don't exist on
/// Windows at all (there's no POSIX uid/gid concept there), which broke the
/// Windows CI build under the old approach. An actual `#[cfg(...)]`
/// attribute excludes the Linux-only body from non-Linux compilation
/// entirely, not just from running.
#[cfg(target_os = "linux")]
fn docker_run_user_flag_args() -> Vec<String> {
    vec![
        "--user".to_owned(),
        format!("{}:{}", unsafe { libc::getuid() }, unsafe {
            libc::getgid()
        }),
    ]
}

#[cfg(not(target_os = "linux"))]
fn docker_run_user_flag_args() -> Vec<String> {
    Vec::new()
}

/// Builds a `docker run` invocation that mounts only the current working
/// directory (read-write), attaches the container to `network` so it can
/// reach the credential proxy at `network.gateway_ip`, and passes `env_vars`
/// explicitly via `-e` (never relying on inherited process environment,
/// since `docker run -e VAR` with no value pulls from the *calling*
/// process's environment, which would leak host env vars into the
/// container unintentionally).
///
/// Errs (fail closed) rather than building an invocation that would mount
/// an unsafe path — see `append_ca_bundle_mount`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn docker_run_command(
    command: &str,
    network: &DockerRunNetwork,
    workdir: &Path,
    git_mounts: Option<&GitMounts>,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    env_vars: &std::collections::HashMap<String, String>,
    stdin_is_terminal: bool,
    agent_image: &str,
    memory_limit: Option<&str>,
    cpus_limit: Option<&str>,
    isolated_paths: &[String],
    extra_paths: &[super::extra_paths::ResolvedExtraPath],
) -> Result<(String, Vec<String>), String> {
    // The agent's working directory: the caller's cwd, or for a
    // `--worktree` run the worktree (see `handlers::run::worktree`).
    let cwd_str = workdir.to_string_lossy().into_owned();

    let mut args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        // Reusing the per-run network's name as the container's own name
        // gives the caller a deterministic handle to explicitly `docker
        // stop` this exact container during teardown, rather than relying
        // solely on `docker run`'s own SIGINT-forwarding behavior (which
        // doesn't apply to every termination path — e.g. this process
        // being killed non-gracefully) to have already stopped it.
        "--name".to_owned(),
        network.name.clone(),
        // Interactive agents (Claude Code, Cursor, Codex) need a stdin
        // stream; without `-i` the container's stdin is /dev/null and
        // every interactive TUI breaks. `-t` is only safe to add when the
        // caller's own stdin is a real terminal.
        "-i".to_owned(),
    ];
    if stdin_is_terminal {
        args.push("-t".to_owned());
    }
    args.extend([
        // The agent container itself never holds NET_ADMIN or any other
        // added capability — the network-layer egress firewall is set up
        // by a separate, short-lived helper container this one joins the
        // network namespace of (see `start_netns_holder` and the
        // `--network container:<holder>` below). Namespace rules are
        // shared by anything attached to that namespace; the capability to
        // change them is not, so this container can use the firewall but
        // never touch it.
        "--cap-drop".to_owned(),
        "ALL".to_owned(),
        "--security-opt".to_owned(),
        "no-new-privileges".to_owned(),
        // A real init process as PID 1 (Docker bundles tini for this)
        // reaps zombie processes and forwards signals correctly — without
        // it, an agent that spawns and orphans subprocesses (build tools,
        // language servers) can leak zombies for the life of the
        // container. Always on: there's no legitimate workload this could
        // break, unlike the opt-in memory/cpus limits above.
        "--init".to_owned(),
        // A generous but finite cap on the container's process count. Not
        // meant to constrain any real workload — a coding agent spawning
        // build tools, test runners, and language servers comes nowhere
        // close to this — it exists purely to contain a fork bomb (bug or
        // malicious) to the container's own cgroup instead of letting it
        // exhaust the host's PID table. Always on for the same reason
        // `--init` is: no real cost, meaningful downside blocked.
        "--pids-limit".to_owned(),
        "2048".to_owned(),
    ]);
    args.extend(docker_run_user_flag_args());
    args.extend([
        "--network".to_owned(),
        format!("container:{}", netns_holder_name(network)),
    ]);
    // Opt-in only — see `AgentSandboxProfile::memory`/`cpus`. No default
    // cap: an automatic one could silently break a legitimately
    // memory/CPU-hungry task with no warning, so this only applies when a
    // profile explicitly asks for it.
    if let Some(memory) = memory_limit {
        args.extend(["--memory".to_owned(), memory.to_owned()]);
    }
    if let Some(cpus) = cpus_limit {
        args.extend(["--cpus".to_owned(), cpus.to_owned()]);
    }

    append_filesystem_mounts(&mut args, &cwd_str, denied_read_paths, denied_write_paths)?;
    append_isolated_path_mounts(&mut args, &cwd_str, isolated_paths)?;
    if let Some(git_mounts) = git_mounts {
        append_git_mounts(&mut args, git_mounts)?;
    }
    append_extra_path_mounts(
        &mut args,
        &cwd_str,
        extra_paths,
        git_mounts,
        denied_read_paths,
        denied_write_paths,
    )?;
    // After every mount of a host folder the agent works in.
    let pins = super::docker_pins::pin_mount_args(&args);
    args.extend(pins);
    append_ca_bundle_mount(&mut args, &cwd_str, env_vars)?;
    append_agent_hook_shim_mount(&mut args, env_vars)?;
    append_mcp_broker_mount(&mut args, network, env_vars)?;

    // A named Docker volume, not a bind mount of the real host home
    // directory, persists login/config state (e.g. Claude Code's
    // ~/.claude) across runs. Named volumes are Docker-managed storage —
    // they don't expose any other host path to the container — so this
    // doesn't reopen the filesystem allow-list `append_filesystem_mounts`
    // exists to provide. Shared across all profiles/runs by design: log
    // in once, every docker-backend run on this machine reuses it.
    args.extend([
        "-v".to_owned(),
        format!("{PERSISTENT_HOME_VOLUME}:{CONTAINER_HOME}"),
        "-e".to_owned(),
        format!("HOME={CONTAINER_HOME}"),
        "-e".to_owned(),
        "STASHBASE_SANDBOX=1".to_owned(),
    ]);

    args.extend(["-w".to_owned(), cwd_str]);

    // Git identity (name/email) is not sensitive the way SSH keys or
    // credentials are, so unlike everything else outside the working
    // directory it's worth forwarding — without it, `git commit` inside
    // the container fails outright with no identity configured, since the
    // container never sees the host's real ~/.gitconfig. Resolved against
    // the working directory, so a repo-local identity wins over the global
    // one. Env vars only (not the .gitconfig file itself), so unrelated
    // host git config (aliases, signing setup pointing at host paths,
    // etc.) doesn't leak in. Caller-provided env vars win if a profile
    // already sets one of these explicitly.
    for (key, value) in host_git_identity_env_vars(workdir) {
        if !env_vars.contains_key(&key) {
            args.push("-e".to_owned());
            args.push(format!("{key}={value}"));
        }
    }

    for (key, value) in env_vars {
        args.push("-e".to_owned());
        args.push(format!("{key}={value}"));
    }
    // FORCE_COLOR is normally set on the outer `docker` process by
    // run_built_command, which has no effect on the container's own
    // environment — set it explicitly here so colored output survives.
    args.push("-e".to_owned());
    args.push(format!(
        "FORCE_COLOR={}",
        super::subprocess::force_color_level()
    ));

    args.extend(terminal_identity_env_args(env_vars, |key| {
        std::env::var(key).ok()
    }));

    args.push(agent_image.to_owned());
    args.push(command.to_owned());
    Ok(("docker".to_owned(), args))
}

/// Named volumes backing a profile's `sandbox.isolated_paths` all start
/// with this, and carry `ISOLATED_PATH_LABEL` (value: the repo-relative
/// path) plus `ISOLATED_PATH_REPO_LABEL` (value: the host repo path) so
/// `agent docker status`/`cleanup` can list them without guessing.
const ISOLATED_PATH_VOLUME_PREFIX: &str = "stashbase-isolated-";
const ISOLATED_PATH_LABEL: &str = "stashbase.isolated-path";
const ISOLATED_PATH_REPO_LABEL: &str = "stashbase.repo";

/// Normalizes a `sandbox.isolated_paths` entry (`./node_modules/` →
/// `node_modules`) and rejects anything that could escape the working
/// directory or shadow it entirely — absolute paths, `..` components, or
/// the working directory itself.
pub(crate) fn normalize_isolated_path(path: &str) -> Result<String, String> {
    let trimmed = path.trim().trim_end_matches('/');
    let trimmed = trimmed.strip_prefix("./").unwrap_or(trimmed);
    if trimmed.is_empty() || trimmed == "." {
        return Err(format!(
            "isolated path '{path}' must name a directory inside the working directory, not the working directory itself"
        ));
    }
    if trimmed.starts_with('/') {
        return Err(format!(
            "isolated path '{path}' must be relative to the working directory"
        ));
    }
    if trimmed
        .split('/')
        .any(|part| part == ".." || part.is_empty())
    {
        return Err(format!(
            "isolated path '{path}' must not contain '..' or empty components"
        ));
    }
    Ok(trimmed.to_owned())
}

/// Per-repo, per-path volume name: the same repo + path always maps to the
/// same volume (so installs persist across runs), while two repos — or two
/// isolated paths in one repo — never share one.
pub(crate) fn isolated_path_volume_name(cwd: &str, path: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("{cwd}\0{path}").as_bytes());
    let hex: String = digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{ISOLATED_PATH_VOLUME_PREFIX}{hex}")
}

/// Mounts a per-repo named volume over each isolated path, shadowing the
/// host's copy of that directory inside the container — e.g. so a macOS
/// host's `node_modules` (darwin-only native binaries) and the Linux
/// container's never overwrite each other. Must come after the working
/// directory's own bind mount.
fn append_isolated_path_mounts(
    args: &mut Vec<String>,
    cwd: &str,
    isolated_paths: &[String],
) -> Result<(), String> {
    for path in isolated_paths {
        let path = normalize_isolated_path(path)?;
        args.extend([
            "-v".to_owned(),
            format!("{}:{cwd}/{path}", isolated_path_volume_name(cwd, &path)),
        ]);
    }
    Ok(())
}

/// Creates the volume for an isolated path if it doesn't exist yet. A
/// fresh named volume is root-owned, which the agent container can't write
/// to when it runs as the host uid (Linux) — so, like the persistent home
/// directory in the image, it's made world-writable once at creation time
/// by a short-lived root helper container. Returns whether it was newly
/// created (i.e. is empty and still needs an install).
pub(crate) fn ensure_isolated_path_volume(
    cwd: &str,
    path: &str,
    image: &str,
) -> Result<bool, String> {
    let path = normalize_isolated_path(path)?;
    let name = isolated_path_volume_name(cwd, &path);
    let exists = std::process::Command::new("docker")
        .args(["volume", "inspect", &name])
        .output()
        .map_err(|error| format!("failed to run `docker volume inspect`: {error}"))?
        .status
        .success();
    if exists {
        return Ok(false);
    }
    let create = std::process::Command::new("docker")
        .args([
            "volume",
            "create",
            "--label",
            &format!("{ISOLATED_PATH_LABEL}={path}"),
            "--label",
            &format!("{ISOLATED_PATH_REPO_LABEL}={cwd}"),
            &name,
        ])
        .output()
        .map_err(|error| format!("failed to run `docker volume create`: {error}"))?;
    if !create.status.success() {
        return Err(String::from_utf8_lossy(&create.stderr).trim().to_owned());
    }
    let chmod = std::process::Command::new("docker")
        .args([
            "run",
            "--rm",
            "--user",
            "0",
            "-v",
            &format!("{name}:/isolated"),
            "--entrypoint",
            "chmod",
            image,
            "0777",
            "/isolated",
        ])
        .output()
        .map_err(|error| format!("failed to prepare volume {name}: {error}"))?;
    if !chmod.status.success() {
        return Err(format!(
            "failed to prepare volume {name}: {}",
            String::from_utf8_lossy(&chmod.stderr).trim()
        ));
    }
    Ok(true)
}

pub(crate) struct IsolatedPathVolume {
    pub name: String,
    pub repo: String,
    pub path: String,
}

/// Every isolated-path volume on this machine, across all repos.
pub(crate) fn list_isolated_path_volumes() -> Result<Vec<IsolatedPathVolume>, String> {
    let output = std::process::Command::new("docker")
        .args([
            "volume",
            "ls",
            "--filter",
            &format!("label={ISOLATED_PATH_LABEL}"),
            "--format",
            &format!(
                "{{{{.Name}}}}\t{{{{.Label \"{ISOLATED_PATH_REPO_LABEL}\"}}}}\t{{{{.Label \"{ISOLATED_PATH_LABEL}\"}}}}"
            ),
        ])
        .output()
        .map_err(|error| format!("failed to run `docker volume ls`: {error}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\t');
            let name = fields.next()?.trim();
            if !name.starts_with(ISOLATED_PATH_VOLUME_PREFIX) {
                return None;
            }
            Some(IsolatedPathVolume {
                name: name.to_owned(),
                repo: fields.next().unwrap_or("").to_owned(),
                path: fields.next().unwrap_or("").to_owned(),
            })
        })
        .collect())
}

/// Removes the isolated-path volumes of every run whose working directory
/// was `dir` or inside it — i.e. an agent worktree's, when the worktree is
/// removed. A worktree path is unique per run, so its volumes would never
/// be reused and would otherwise pile up. Returns one message per volume
/// that couldn't be removed; without Docker there's nothing to remove.
pub(crate) fn remove_isolated_path_volumes_under(dir: &Path) -> Vec<String> {
    if docker_enforcement_error().is_some() {
        return Vec::new();
    }
    let volumes = match list_isolated_path_volumes() {
        Ok(volumes) => volumes,
        Err(error) => return vec![format!("failed to list isolated path volumes: {error}")],
    };
    volumes
        .into_iter()
        .filter(|volume| Path::new(&volume.repo).starts_with(dir))
        .filter_map(|volume| {
            remove_volume(&volume.name)
                .err()
                .map(|error| format!("{} ({}): {error}", volume.name, volume.path))
        })
        .collect()
}

pub(crate) fn remove_volume(name: &str) -> Result<(), String> {
    let output = std::process::Command::new("docker")
        .args(["volume", "rm", name])
        .output()
        .map_err(|error| format!("failed to run `docker volume rm`: {error}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
    }
    Ok(())
}

/// What a `--worktree` run's container needs besides the worktree itself —
/// see `append_git_mounts`.
#[derive(Debug, Clone)]
pub(crate) struct GitMounts {
    pub common_dir: PathBuf,
    pub admin_dir: PathBuf,
}

impl From<&super::worktree::RunWorktree> for GitMounts {
    fn from(worktree: &super::worktree::RunWorktree) -> Self {
        GitMounts {
            common_dir: worktree.common_dir.clone(),
            admin_dir: worktree.admin_dir.clone(),
        }
    }
}

/// Mounts each `[workspace] extra_paths` directory at its own host path
/// (read-only when the entry says so or a deny rule covers the whole
/// directory), then shadows the deny rules nested under it, like the
/// working directory's own mount. Paths arrive already validated (see
/// `extra_paths::resolve_extra_paths`). Must come after the run's own git
/// mounts, so a linked worktree's admin dir lands on top of their tmpfs.
///
/// Git keeps working in each extra repo, without giving the agent anything
/// host git would later execute (see `append_git_mounts`):
/// - A repo with a `.git` directory gets its `config`, `hooks/`,
///   `modules/` and `config.worktree` overlaid read-only. `HEAD` and
///   `index` stay writable — unlike the worktree case this *is* the
///   checkout the agent works in. A `commondir` the agent creates can't be
///   prevented by a mount; `extra_paths::GitDirWatch` removes it after the
///   run.
/// - A linked worktree (`.git` is a `gitdir:` file) also needs its
///   repository's common dir, mounted like `append_git_common_mounts` does
///   unless already visible through the working directory or another extra
///   path. Its `.git` file and admin dir's `commondir`/`gitdir` pointers
///   are read-only, so the agent can't redirect host git elsewhere.
fn append_extra_path_mounts(
    args: &mut Vec<String>,
    cwd: &str,
    extra_paths: &[super::extra_paths::ResolvedExtraPath],
    run_git_mounts: Option<&GitMounts>,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
) -> Result<(), String> {
    let mut writable = Vec::new();
    for extra in extra_paths {
        let root = extra.path.to_string_lossy().into_owned();
        if root.is_empty() || root == "/" || root.contains(':') {
            return Err(format!("refusing to mount workspace extra path '{root}'"));
        }
        let (read_paths, write_paths) =
            expand_denied_paths(cwd, &root, denied_read_paths, denied_write_paths)?;
        let read_only = extra.read_only || write_paths.contains(&root);
        if read_only {
            args.extend(["-v".to_owned(), format!("{root}:{root}:ro")]);
        } else {
            args.extend(["-v".to_owned(), format!("{root}:{root}")]);
            writable.push(extra.path.clone());
        }
        append_denied_path_shadows(args, &root, &read_paths, &write_paths)?;
    }

    let mut visible_roots: Vec<PathBuf> = vec![PathBuf::from(cwd)];
    visible_roots.extend(extra_paths.iter().map(|extra| extra.path.clone()));
    let mut mounted_common_dirs: Vec<PathBuf> = run_git_mounts
        .map(|mounts| mounts.common_dir.clone())
        .into_iter()
        .collect();
    let read_only_overlay = |args: &mut Vec<String>, path: &Path| {
        if path.exists() {
            let path = path.to_string_lossy();
            args.extend(["-v".to_owned(), format!("{path}:{path}:ro")]);
        }
    };
    for root in &writable {
        let git = root.join(".git");
        if git.is_dir() {
            let hooks = git.join("hooks");
            std::fs::create_dir_all(&hooks)
                .map_err(|error| format!("failed to create {}: {error}", hooks.display()))?;
            for name in ["config", "hooks", "modules", "config.worktree"] {
                read_only_overlay(args, &git.join(name));
            }
            continue;
        }
        let Some(mounts) = linked_worktree_git_mounts(root)? else {
            continue;
        };
        if visible_roots
            .iter()
            .any(|visible| mounts.common_dir.starts_with(visible))
        {
            // Already mounted with its parent; nothing to hide or restore.
        } else {
            if !mounted_common_dirs.contains(&mounts.common_dir) {
                append_git_common_mounts(args, &mounts.common_dir)?;
                mounted_common_dirs.push(mounts.common_dir.clone());
            }
            append_git_admin_mounts(args, &mounts.admin_dir)?;
        }
        read_only_overlay(args, &git);
        for name in ["commondir", "gitdir"] {
            read_only_overlay(args, &mounts.admin_dir.join(name));
        }
    }
    Ok(())
}

/// For a linked worktree (its `.git` is a `gitdir: <admin dir>` file), the
/// admin dir and the repository's common dir that the admin dir's
/// `commondir` names. `None` for anything else.
pub(crate) fn linked_worktree_git_mounts(worktree: &Path) -> Result<Option<GitMounts>, String> {
    let pointer = worktree.join(".git");
    if !std::fs::symlink_metadata(&pointer).is_ok_and(|meta| meta.is_file()) {
        return Ok(None);
    }
    let contents = std::fs::read_to_string(&pointer)
        .map_err(|error| format!("cannot read {}: {error}", pointer.display()))?;
    let Some(admin) = contents.trim_end().strip_prefix("gitdir: ") else {
        return Err(format!("{} has unexpected contents", pointer.display()));
    };
    let admin_dir = worktree
        .join(admin)
        .canonicalize()
        .map_err(|_| format!("{} points at a missing git dir", pointer.display()))?;
    let commondir_file = admin_dir.join("commondir");
    let Ok(commondir) = std::fs::read_to_string(&commondir_file) else {
        // A submodule's `.git` file points at its full git dir under the
        // superproject's `modules/`; there is no separate common dir.
        return Ok(None);
    };
    let common_dir = admin_dir
        .join(commondir.trim_end())
        .canonicalize()
        .map_err(|_| format!("{} points at a missing directory", commondir_file.display()))?;
    if admin_dir.parent() != Some(common_dir.join("worktrees").as_path()) {
        return Err(format!(
            "{} isn't a worktree of the repository at {}",
            worktree.display(),
            common_dir.display()
        ));
    }
    Ok(Some(GitMounts {
        common_dir,
        admin_dir,
    }))
}

/// Mounts the repo's common git dir so git inside the agent's worktree
/// works, without giving the agent anything the *host's* git would later
/// execute or act on.
///
/// The whole common dir is mounted read-write, not piecemeal: a partial
/// mount (only `objects/`, `refs/` and the worktree's admin dir) lost every
/// branch in the feasibility spike — a `git gc` in the container packed
/// all refs into an unmounted `packed-refs` (discarded with the container)
/// while deleting the loose refs on the host. Read-only overlays, appended
/// after the rw mount so they shadow it, then cover what host git runs or
/// relies on: `config` (e.g. `core.fsmonitor`, `core.hooksPath`), `hooks/`,
/// `modules/` (submodule configs), and the main checkout's `HEAD` and
/// `index` (which would otherwise let the agent switch the user's branch).
/// `hooks/` is pre-created on the host if missing, since an absent mount
/// target would let the agent create it in the writable parent. Other
/// worktrees' admin dirs are hidden behind a tmpfs — their `commondir`
/// files are as dangerous as ours and nothing restores them after the run
/// — and this run's own admin dir is bind-mounted back on top.
///
/// The user's checkout itself is never mounted: only these paths and the
/// worktree (at the same host paths, so the worktree's `.git` pointer
/// resolves inside the container).
fn append_git_mounts(args: &mut Vec<String>, mounts: &GitMounts) -> Result<(), String> {
    append_git_common_mounts(args, &mounts.common_dir)?;
    append_git_admin_mounts(args, &mounts.admin_dir)
}

/// The common-dir half of `append_git_mounts`: the rw mount, its read-only
/// overlays, and the tmpfs over `worktrees/`. Admin dirs go back on top
/// with `append_git_admin_mounts`.
fn append_git_common_mounts(args: &mut Vec<String>, common_dir: &Path) -> Result<(), String> {
    let common = common_dir.to_string_lossy().into_owned();
    if common.is_empty() || common == "/" {
        return Err("refusing to mount an empty or root git directory".to_owned());
    }
    let hooks = common_dir.join("hooks");
    std::fs::create_dir_all(&hooks)
        .map_err(|error| format!("failed to create {}: {error}", hooks.display()))?;

    args.extend(["-v".to_owned(), format!("{common}:{common}")]);
    for name in [
        "config",
        "hooks",
        "modules",
        "config.worktree",
        "HEAD",
        "index",
    ] {
        let path = common_dir.join(name);
        if path.exists() {
            let path = path.to_string_lossy();
            args.extend(["-v".to_owned(), format!("{path}:{path}:ro")]);
        }
    }
    let worktrees = common_dir.join("worktrees").to_string_lossy().into_owned();
    args.extend(["--tmpfs".to_owned(), worktrees]);
    Ok(())
}

/// Mounts one worktree's admin dir back over the common dir's hidden
/// `worktrees/`, with its worktree config read-only on top (see
/// `worktree::WORKTREE_CONFIG_PLACEHOLDER`).
fn append_git_admin_mounts(args: &mut Vec<String>, admin_dir: &Path) -> Result<(), String> {
    let admin = admin_dir.to_string_lossy().into_owned();
    args.extend(["-v".to_owned(), format!("{admin}:{admin}")]);
    // The run creates the placeholder; create it here too if missing, since
    // an absent mount target would let the agent create it.
    let worktree_config = admin_dir.join("config.worktree");
    if std::fs::symlink_metadata(&worktree_config).is_err() {
        std::fs::write(&worktree_config, "")
            .map_err(|error| format!("failed to create {}: {error}", worktree_config.display()))?;
    }
    let worktree_config = worktree_config.to_string_lossy();
    args.extend([
        "-v".to_owned(),
        format!("{worktree_config}:{worktree_config}:ro"),
    ]);
    Ok(())
}

fn append_filesystem_mounts(
    args: &mut Vec<String>,
    cwd: &str,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
) -> Result<(), String> {
    let (read_paths, write_paths) =
        expand_denied_paths(cwd, cwd, denied_read_paths, denied_write_paths)?;

    let cwd_is_denied_write = write_paths.iter().any(|path| path == cwd);
    if cwd_is_denied_write {
        args.extend(["-v".to_owned(), format!("{cwd}:{cwd}:ro")]);
    } else {
        args.extend(["-v".to_owned(), format!("{cwd}:{cwd}")]);
    }
    append_denied_path_shadows(args, cwd, &read_paths, &write_paths)
}

/// Expands the deny rules (relative entries resolve against `cwd`) for one
/// mounted root. Only the mounted roots are visible in the container, so
/// pattern expansion never needs to look outside `root`.
fn expand_denied_paths(
    cwd: &str,
    root: &str,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
) -> Result<(Vec<String>, Vec<String>), String> {
    let scope = Some(Path::new(root));
    let read_paths =
        super::fs_rules::expand_policy_entries(denied_read_paths, Path::new(cwd), scope)?;
    let write_paths =
        super::fs_rules::expand_policy_entries(denied_write_paths, Path::new(cwd), scope)?;
    Ok((read_paths, write_paths))
}

/// Shadows the denied paths nested under one mounted root. Must come after
/// that root's own bind mount.
fn append_denied_path_shadows(
    args: &mut Vec<String>,
    root: &str,
    read_paths: &[String],
    write_paths: &[String],
) -> Result<(), String> {
    for path in read_paths {
        // A missing mount target inside the cwd bind mount makes Docker
        // create an empty placeholder at that path on the host, which then
        // reappears every session even after the user deletes it. Nothing
        // to hide if it doesn't exist.
        if !is_nested_under(path, root) || !Path::new(path).exists() {
            continue;
        }
        // `--tmpfs` only accepts a directory target; a file target fails
        // container creation outright ("not a directory"). For a denied
        // file, bind-mount a genuine empty regular file over it read-only
        // instead — not `/dev/null`, which works for hiding content (reads
        // return nothing, writes are discarded) but is a character device,
        // not a regular file: `ls -l` shows `crw-rw-rw-`, `stat()`/
        // `os.path.isfile()` disagree with a normal file, and it's
        // confusing enough in practice that a coding agent inspecting it
        // has been observed flagging it as broken and offering to "fix"
        // it. The regular file used here is also unreadable (mode 000), so
        // reading a denied file fails with "Permission denied" — matching
        // the native macOS backend — instead of silently looking empty.
        if PathBuf::from(path).is_dir() {
            args.extend(["--tmpfs".to_owned(), path.clone()]);
        } else {
            let shadow_file = blocked_shadow_file_path()?;
            args.extend(["-v".to_owned(), format!("{shadow_file}:{path}:ro")]);
        }
    }

    for path in write_paths {
        // Same as above: a missing source would be created on the host.
        if path == root || !is_nested_under(path, root) || !Path::new(path).exists() {
            continue;
        }
        if read_paths
            .iter()
            .any(|read| read == path || is_nested_under(path, read))
        {
            continue;
        }
        args.extend(["-v".to_owned(), format!("{path}:{path}:ro")]);
    }
    Ok(())
}

/// The host-side path of a genuine, empty, world-readable regular file used
/// as the shadow-mount source for a denied-read file (see
/// `append_filesystem_mounts`) — created once and reused across runs, since
/// it never needs to change. Kept in the system temp directory rather than
/// bundled into the image because a bind mount's source must be a host
/// path; it can't reference a path from inside the image itself.
///
/// Shared with the native backend's bubblewrap invocation (see
/// `subprocess.rs`), which has the exact same need for the exact same
/// reason: `--ro-bind`/`-v` both preserve the *source's* file type at the
/// mount target, and `/dev/null` is a character device, not a regular
/// file — confusing enough in practice (`ls -l` shows `crw-rw-rw-`,
/// `stat()`/`os.path.isfile()` disagree with a normal file) that a coding
/// agent inspecting one has been observed flagging it as broken.
// Only the native Linux (bubblewrap) backend uses this now.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn empty_shadow_file_path() -> Result<String, String> {
    let path = std::env::temp_dir().join("stashbase-docker-empty-shadow-file");
    if !path.exists() {
        std::fs::write(&path, []).map_err(|error| {
            format!(
                "failed to create the empty shadow file at {}: {error}",
                path.display()
            )
        })?;
    }
    Ok(path.to_string_lossy().into_owned())
}

/// The host-side path of an empty, *unreadable* (mode 000) regular file used
/// as the Docker backend's shadow-mount source for a denied-read file, so
/// reading it inside the container fails with "Permission denied" rather
/// than returning empty content. This holds even for root in the container:
/// the agent container runs with `--cap-drop ALL`, so root has no
/// CAP_DAC_OVERRIDE/CAP_DAC_READ_SEARCH to bypass the mode bits, and the
/// `:ro` mount stops anyone `chmod`ing it back (EROFS). Tools that load
/// `.env` automatically (Bun, dotenv) treat an unreadable file like a
/// missing one, so runs still work — values arrive as env vars via the
/// profile instead. Separate from `empty_shadow_file_path` because the
/// native bubblewrap backend shares that one and isn't changed here. The
/// mode is re-applied on every call in case something loosened it.
pub(crate) fn blocked_shadow_file_path() -> Result<String, String> {
    let path = std::env::temp_dir().join("stashbase-docker-blocked-shadow-file");
    ensure_blocked_file(&path)?;
    Ok(path.to_string_lossy().into_owned())
}

/// Creates `path` as an empty file if missing, and makes sure its mode is
/// 000. Split out from `blocked_shadow_file_path` so tests can exercise it
/// on their own file instead of the shared one other tests rely on.
fn ensure_blocked_file(path: &Path) -> Result<(), String> {
    // `create_new` rather than check-then-write: another caller (a parallel
    // test, a second run) may create the file and set its mode to 000 in
    // between, and writing to it then fails with "Permission denied".
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(format!(
                "failed to create the blocked shadow file at {}: {error}",
                path.display()
            ))
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Only touch the mode when it's wrong: on Linux the temp dir is
        // shared between users, and a file another user already created
        // (correctly, as 000) can't be chmod'ed by us — but needs no change.
        let mode = std::fs::metadata(path)
            .map_err(|error| format!("failed to inspect {}: {error}", path.display()))?
            .permissions()
            .mode();
        if mode & 0o777 != 0 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).map_err(
                |error| {
                    format!(
                        "failed to restrict the blocked shadow file at {}: {error}",
                        path.display()
                    )
                },
            )?;
        }
    }
    Ok(())
}

/// Env vars whose value is a filesystem path to the proxy's temporary CA
/// certificate (see `Proxy::start_inner`'s `child_env` construction in
/// `proxy.rs`). The container only sees the working directory by default,
/// so these paths must be bind-mounted read-only or TLS interception
/// breaks for every tool that reads one of them to trust the proxy.
const CA_BUNDLE_ENV_KEYS: &[&str] = &[
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "CODEX_CA_CERTIFICATE",
];

/// Reads `key` as git itself resolves it from `dir` — worktree, then
/// repo-local, then global (including `includeIf` sections whose
/// conditions match `dir`), then system config.
fn host_git_config(dir: &Path, key: &str) -> Option<String> {
    read_git_config(git_config_command(dir, key))
}

fn git_config_command(dir: &Path, key: &str) -> std::process::Command {
    let mut command = std::process::Command::new("git");
    command.arg("-C").arg(dir).args(["config", "--get", key]);
    command
}

fn read_git_config(mut command: std::process::Command) -> Option<String> {
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Host env vars that tell a TUI which terminal it is running in.
///
/// `TERM`/`COLORTERM` drive capability detection (truecolor support, theme
/// selection) in TUIs like Codex's — FORCE_COLOR alone only covers basic
/// on/off color, not that. `TERM_PROGRAM`, `TERM_PROGRAM_VERSION` and
/// `LC_TERMINAL` are how agents like Claude Code and Codex pick a desktop
/// notification method (OSC 9/777/99 or the bell) when a turn finishes or
/// they need input. Those escape sequences pass through `docker run -t`
/// untouched, so any terminal or multiplexer wrapping the pane (Ghostty,
/// iTerm2, kitty, herdr, tmux, ...) receives them just as it would outside
/// the sandbox — but only if the agent knows which terminal it is in.
const FORWARDED_TERMINAL_ENV_VARS: [&str; 5] = [
    "TERM",
    "COLORTERM",
    "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION",
    "LC_TERMINAL",
];

/// `-e` args forwarding [`FORWARDED_TERMINAL_ENV_VARS`] from the host,
/// since the container has no controlling terminal of its own to detect
/// these from. Caller-provided env vars still win.
fn terminal_identity_env_args(
    env_vars: &std::collections::HashMap<String, String>,
    host_env: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut args = Vec::new();
    for key in FORWARDED_TERMINAL_ENV_VARS {
        if env_vars.contains_key(key) {
            continue;
        }
        if let Some(value) = host_env(key) {
            args.push("-e".to_owned());
            args.push(format!("{key}={value}"));
        }
    }
    args
}

/// Reads the host's effective git identity (`user.name`/`user.email`) for
/// `workdir` — so a repo-local identity wins over the global one, just as
/// it would for `git commit` on the host — and maps it to the env vars git
/// itself honors for both authoring and committing. Those env vars take
/// precedence over every config file inside the container, which is why
/// the identity has to be resolved against the repo here rather than read
/// from global config alone. Returns an empty map if neither is
/// configured — this is a convenience, not a requirement, and the
/// container works fine without it (git commands that don't need an
/// identity still run).
fn host_git_identity_env_vars(workdir: &Path) -> std::collections::HashMap<String, String> {
    let mut vars = std::collections::HashMap::new();
    if let Some(name) = host_git_config(workdir, "user.name") {
        vars.insert("GIT_AUTHOR_NAME".to_owned(), name.clone());
        vars.insert("GIT_COMMITTER_NAME".to_owned(), name);
    }
    if let Some(email) = host_git_config(workdir, "user.email") {
        vars.insert("GIT_AUTHOR_EMAIL".to_owned(), email.clone());
        vars.insert("GIT_COMMITTER_EMAIL".to_owned(), email);
    }
    vars
}

/// Mounts each distinct CA-bundle path found in `env_vars` into the
/// container read-only, as the single file — never its parent directory,
/// which on a typical system temp path (`/tmp/stashbase-proxy-ca-*.pem`)
/// would otherwise expose every other process's and every other agent
/// run's temp files to the container. Refuses (fails closed, per this
/// project's sandboxing policy) rather than mounting a path that is not
/// absolute or that resolves to the filesystem root — both would defeat
/// the filesystem allow-list this backend exists to provide.
fn append_ca_bundle_mount(
    args: &mut Vec<String>,
    cwd: &str,
    env_vars: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    let mut mounted_paths: Vec<String> = Vec::new();
    for key in CA_BUNDLE_ENV_KEYS {
        let Some(path) = env_vars.get(*key) else {
            continue;
        };
        if path.is_empty() || is_nested_under(path, cwd) || path == cwd {
            // Already visible through the cwd mount.
            continue;
        }
        if !PathBuf::from(path).is_absolute() {
            return Err(format!(
                "refusing to mount non-absolute CA bundle path into the Docker sandbox: {path}"
            ));
        }
        if path == "/" {
            return Err(
                "refusing to mount the filesystem root into the Docker sandbox as a CA bundle path"
                    .to_owned(),
            );
        }
        if mounted_paths.iter().any(|mounted| mounted == path) {
            continue;
        }
        args.extend(["-v".to_owned(), format!("{path}:{path}:ro")]);
        mounted_paths.push(path.clone());
    }
    Ok(())
}

/// Copies `files` (relative to the sandbox home) out of the persistent home
/// volume into a host staging directory, runs `edit` on it, and, when
/// `write_back`, copies them back. Runs the default image as the same user
/// agent runs use, with no network, so the files keep the owner the agent
/// expects.
pub(crate) fn with_persistent_home_files(
    files: &[&str],
    write_back: bool,
    edit: impl FnOnce(&Path) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let image_exists = std::process::Command::new("docker")
        .args(["image", "inspect", DEFAULT_SANDBOX_IMAGE])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|error| anyhow::anyhow!("Docker is not available: {error}"))?
        .success();
    if !image_exists {
        anyhow::bail!(
            "the Docker sandbox image {DEFAULT_SANDBOX_IMAGE} is missing; build it with `stashbase agent docker build`"
        );
    }
    let staging =
        std::env::temp_dir().join(format!("stashbase-docker-home-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&staging)?;
    let staging_text = staging.to_string_lossy().into_owned();
    let copy = |mount: String, script: &str| -> anyhow::Result<()> {
        let mut args = vec![
            "run".to_owned(),
            "--rm".to_owned(),
            "--network".to_owned(),
            "none".to_owned(),
        ];
        args.extend(docker_run_user_flag_args());
        args.extend([
            "-v".to_owned(),
            format!("{PERSISTENT_HOME_VOLUME}:{CONTAINER_HOME}"),
            "-v".to_owned(),
            mount,
            "--entrypoint".to_owned(),
            "/bin/sh".to_owned(),
            DEFAULT_SANDBOX_IMAGE.to_owned(),
            "-c".to_owned(),
            script.to_owned(),
            "sh".to_owned(),
        ]);
        args.extend(files.iter().map(|file| (*file).to_owned()));
        let output = std::process::Command::new("docker").args(&args).output()?;
        if !output.status.success() {
            anyhow::bail!(
                "failed to access the Docker sandbox home: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    };
    let result = (|| {
        copy(
            format!("{staging_text}:/stashbase-staging"),
            r#"for f in "$@"; do if [ -f "/home/agent/$f" ]; then mkdir -p "/stashbase-staging/$(dirname "$f")" && cp "/home/agent/$f" "/stashbase-staging/$f" || exit 1; fi; done"#,
        )?;
        edit(&staging)?;
        if write_back {
            copy(
                format!("{staging_text}:/stashbase-staging:ro"),
                r#"for f in "$@"; do if [ -f "/stashbase-staging/$f" ]; then mkdir -p "/home/agent/$(dirname "$f")" && cp "/stashbase-staging/$f" "/home/agent/$f" || exit 1; fi; done"#,
            )?;
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result
}

/// Stands in for the Stashbase CLI, which the sandbox image doesn't have, so
/// agent hooks configured as `stashbase agent hooks` run on the host through
/// the Agent Proxy. Exit 2 blocks the tool call in Claude Code and Codex, so
/// an unreachable broker never lets an install through unchecked.
pub(crate) const AGENT_HOOK_SHIM: &str = r#"#!/bin/sh
# Stashbase agent hook stand-in, mounted by `stashbase agent run`.
if [ "$#" -eq 2 ] && [ "$1" = agent ] && [ "$2" = hooks ]; then
  if [ -z "${STASHBASE_AGENT_HOOK_URL:-}" ] || ! command -v curl >/dev/null 2>&1; then
    echo "Stashbase dependency check is unavailable in this sandbox." >&2
    exit 2
  fi
  curl -sS --fail-with-body --noproxy '*' -X POST \
    -H "Authorization: Bearer ${STASHBASE_HOOK_BROKER_TOKEN:-}" \
    --data-binary @- "$STASHBASE_AGENT_HOOK_URL" || {
    echo "Stashbase dependency check failed; blocking this command." >&2
    exit 2
  }
  exit 0
fi
if [ "$#" -eq 4 ] && [ "$1" = agent ] && [ "$2" = mcp ] && [ "$3" = connect ]; then
  if ! command -v bash >/dev/null 2>&1; then
    echo "stashbase: stdio MCP servers need bash in the sandbox image." >&2
    exit 1
  fi
  exec bash /usr/local/lib/stashbase/mcp-connect "$4"
fi
echo "stashbase: only 'stashbase agent hooks' and 'stashbase agent mcp connect' are available inside the agent sandbox." >&2
exit 1
"#;

/// `stashbase agent mcp connect <server>` inside the container, where there
/// is no CLI: the same upgrade request the real command sends, then a byte
/// pipe. It holds no policy; the proxy checks every message. Agents that
/// clear their MCP servers' environment (Codex) find the broker in
/// `MCP_BROKER_FILE`, which only this run's agent container has. Mounted at
/// `MCP_CONNECT_SCRIPT_PATH` and run by `AGENT_HOOK_SHIM`.
pub(crate) const MCP_CONNECT_SCRIPT: &str = r#"#!/usr/bin/env bash
name=$1
cr=$'\r'
# Agents show a failed `initialize` but rarely an MCP server's stderr, so a
# failure also answers the agent's first request.
fail() {
  echo "$1" >&2
  if IFS= read -r -t 10 request; then
    id=$(printf '%s' "$request" | sed -nE 's/.*"id"[[:space:]]*:[[:space:]]*("[^"]*"|[0-9]+).*/\1/p')
    message=$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')
    printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32002,"message":"%s"}}\n' "${id:-null}" "$message"
  fi
  exit 1
}
url=${STASHBASE_MCP_BROKER_URL:-}
token=${STASHBASE_MCP_BROKER_TOKEN:-}
if [ -z "$url" ] && [ -r /run/stashbase/mcp-broker ]; then
  { read -r url; read -r token; } < /run/stashbase/mcp-broker
fi
if [ -z "$url" ] || [ -z "$token" ]; then
  fail "agent mcp connect only works inside 'stashbase agent run' with a profile that declares [mcp_servers.$name] command"
fi
rest=${url#http://}
hostport=${rest%%/*}
path=/${rest#*/}
exec 3<>"/dev/tcp/${hostport%:*}/${hostport##*:}" || fail "cannot reach the run's Agent Proxy at $hostport; has the run ended?"
printf 'GET %s/%s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nConnection: upgrade\r\nUpgrade: stashbase-mcp\r\n\r\n' \
  "$path" "$name" "$hostport" "$token" >&3
IFS= read -r status <&3
case "$status" in
  "HTTP/1.1 101"*) ;;
  *)
    message=$(timeout 2 cat <&3 | sed -n 's/.*"message":"\([^"]*\)".*/\1/p' | head -n 1)
    [ -n "$message" ] || message="the run's MCP broker refused the connection (${status%"$cr"})"
    fail "$message"
    ;;
esac
while IFS= read -r line <&3; do
  [ -z "${line%"$cr"}" ] && break
done
cat <&3 &
reader=$!
trap 'kill "$reader" 2>/dev/null' EXIT
cat >&3
# bash can't half-close the socket, so tell the broker the agent is done;
# it relays any answers still owed, then closes the connection.
printf '\0stashbase:client-closed\n' >&3
wait "$reader"
"#;

const MCP_CONNECT_SCRIPT_PATH: &str = "/usr/local/lib/stashbase/mcp-connect";

/// Where the agent container finds its run's MCP broker when its MCP
/// servers start without the run's environment.
const MCP_BROKER_FILE: &str = "/run/stashbase/mcp-broker";

/// Labels a stdio MCP server's container with its run's network, so the run
/// removes whatever is left of them at teardown.
const MCP_SERVER_RUN_LABEL: &str = "stashbase.mcp-run";

/// Mounts `AGENT_HOOK_SHIM` as `stashbase` on the container's PATH when the
/// run serves the agent hook route.
fn append_agent_hook_shim_mount(
    args: &mut Vec<String>,
    env_vars: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    let mcp = env_vars.contains_key(crate::handlers::run::mcp_stdio::MCP_BROKER_URL_ENV);
    if !env_vars.contains_key(crate::handlers::run::proxy::AGENT_HOOK_URL_ENV) && !mcp {
        return Ok(());
    }
    if mcp {
        let script = std::env::temp_dir().join("stashbase-mcp-connect-v1");
        std::fs::write(&script, MCP_CONNECT_SCRIPT)
            .map_err(|error| format!("failed to write the MCP connect stand-in: {error}"))?;
        args.extend([
            "-v".to_owned(),
            format!("{}:{MCP_CONNECT_SCRIPT_PATH}:ro", script.to_string_lossy()),
        ]);
    }
    let path = std::env::temp_dir().join("stashbase-agent-hook-shim-v1");
    std::fs::write(&path, AGENT_HOOK_SHIM)
        .map_err(|error| format!("failed to write the agent hook stand-in: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).map_err(
            |error| format!("failed to make the agent hook stand-in executable: {error}"),
        )?;
    }
    args.extend([
        "-v".to_owned(),
        format!("{}:/usr/local/bin/stashbase:ro", path.to_string_lossy()),
    ]);
    Ok(())
}

/// Mounts the run's broker address and token, read-only, at
/// `MCP_BROKER_FILE` in the agent container.
fn append_mcp_broker_mount(
    args: &mut Vec<String>,
    network: &DockerRunNetwork,
    env_vars: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    use crate::handlers::run::mcp_stdio::{MCP_BROKER_TOKEN_ENV, MCP_BROKER_URL_ENV};
    let (Some(url), Some(token)) = (
        env_vars.get(MCP_BROKER_URL_ENV),
        env_vars.get(MCP_BROKER_TOKEN_ENV),
    ) else {
        return Ok(());
    };
    let path = mcp_broker_file(network);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    options
        .open(&path)
        .and_then(|mut file| file.write_all(format!("{url}\n{token}\n").as_bytes()))
        .map_err(|error| format!("failed to write the MCP broker address: {error}"))?;
    args.extend([
        "-v".to_owned(),
        format!("{}:{MCP_BROKER_FILE}:ro", path.to_string_lossy()),
    ]);
    Ok(())
}

fn mcp_broker_file(network: &DockerRunNetwork) -> PathBuf {
    std::env::temp_dir().join(format!("{}-mcp-broker", network.name))
}

/// How to start a stdio MCP server in its own container: the same image,
/// mounts, limits and firewalled network as the agent, but a container the
/// agent can't reach the pipes of. Returns the program, its arguments and
/// the index of the container name, which each connection makes unique.
#[allow(clippy::too_many_arguments)]
pub(crate) fn docker_mcp_server_command(
    server: &str,
    command: &str,
    server_args: &[String],
    network: &DockerRunNetwork,
    workdir: &Path,
    git_mounts: Option<&GitMounts>,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    env_vars: &std::collections::HashMap<String, String>,
    image: &str,
    memory_limit: Option<&str>,
    cpus_limit: Option<&str>,
    isolated_paths: &[String],
    extra_paths: &[super::extra_paths::ResolvedExtraPath],
) -> Result<(String, Vec<String>, usize), String> {
    let (program, mut args) = docker_run_command(
        command,
        network,
        workdir,
        git_mounts,
        denied_read_paths,
        denied_write_paths,
        env_vars,
        false,
        image,
        memory_limit,
        cpus_limit,
        isolated_paths,
        extra_paths,
    )?;
    let name_index = args
        .iter()
        .position(|arg| arg == "--name")
        .map(|index| index + 1)
        .ok_or("docker run invocation has no --name")?;
    args[name_index] = format!("{}-mcp-{server}", network.name);
    args.splice(
        1..1,
        [
            "--label".to_owned(),
            format!("{MCP_SERVER_RUN_LABEL}={}", network.name),
        ],
    );
    args.extend(server_args.iter().cloned());
    Ok((program, args, name_index + 2))
}

/// Removes the run's stdio MCP server containers that are still there, such
/// as those of connections open when the run ended.
fn remove_mcp_server_containers(network: &DockerRunNetwork) {
    let Ok(output) = std::process::Command::new("docker")
        .args([
            "ps",
            "-aq",
            "--filter",
            &format!("label={MCP_SERVER_RUN_LABEL}={}", network.name),
        ])
        .output()
    else {
        return;
    };
    for id in String::from_utf8_lossy(&output.stdout).split_whitespace() {
        stop_container_if_running(id);
    }
}

fn is_nested_under(path: &str, ancestor: &str) -> bool {
    PathBuf::from(path) != PathBuf::from(ancestor)
        && PathBuf::from(path).starts_with(PathBuf::from(ancestor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    /// Serializes the tests that touch the real Docker daemon (image
    /// build/rebuild, container run) — `cargo test`'s default parallelism
    /// otherwise lets e.g. an image rebuild race a concurrent `docker run`
    /// of that same image, causing an intermittent "image not found" or
    /// similar transient failure that has nothing to do with the code
    /// under test.
    fn docker_daemon_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    /// Builds the default sandbox image once per test binary run, for any
    /// test that actually executes `docker run`/`exec` against it (as
    /// opposed to the many tests that only build a `docker_run_command`
    /// argv list without ever invoking Docker for real). `cargo test`'s
    /// default order is not "this file's declaration order" and isn't
    /// guaranteed at all — on a fresh machine with no image already built
    /// (a clean CI runner, unlike a developer's machine that's likely
    /// built it before), a test needing the image can and did run before
    /// `sandbox_image_lifecycle_when_docker_available` (the only test that
    /// used to build it), failing with "image not found" since Docker then
    /// tries to pull a nonexistent, unpublished image instead. Call this
    /// after acquiring `docker_daemon_lock()` and confirming Docker is
    /// reachable, in every test that runs a real container.
    fn ensure_default_sandbox_image_for_tests() {
        static BUILD_ONCE: OnceLock<()> = OnceLock::new();
        BUILD_ONCE.get_or_init(|| {
            if !sandbox_image_exists(&AgentImageSource::Default) {
                build_sandbox_image(&AgentImageSource::Default, false)
                    .expect("building the embedded Dockerfile should succeed for tests");
            }
        });
    }

    #[test]
    fn sandbox_dockerfile_is_embedded_and_non_empty() {
        assert!(SANDBOX_DOCKERFILE.contains("FROM"));
    }

    #[test]
    fn sandbox_dockerfile_declares_the_agent_cli_cachebust_arg_before_installing() {
        let arg_line = SANDBOX_DOCKERFILE
            .lines()
            .position(|line| line.trim() == format!("ARG {AGENT_CLI_CACHEBUST_ARG}"))
            .expect("the cache-bust ARG must be declared");
        let install_line = SANDBOX_DOCKERFILE
            .lines()
            .position(|line| line.contains("claude.ai/install.sh"))
            .expect("the Claude Code install step must exist");
        assert!(arg_line < install_line);
    }

    #[test]
    fn network_created_at_is_normalized_to_utc() {
        // Docker Engine exposes `.Created` as an RFC 3339 string.
        assert_eq!(
            normalize_network_created_at("2026-10-09T09:57:15.791491833+02:00\n"),
            "2026-10-09T07:57:15Z"
        );
        assert_eq!(
            normalize_network_created_at("2026-10-09T07:57:15.791491833Z"),
            "2026-10-09T07:57:15Z"
        );
        assert_eq!(normalize_network_created_at("not-a-date"), "not-a-date");
    }

    #[test]
    fn format_image_age_reads_naturally() {
        let now = chrono::Utc::now();
        assert_eq!(format_image_age(now, now), "today");
        assert_eq!(
            format_image_age(now - chrono::Duration::days(1), now),
            "1 day ago"
        );
        assert_eq!(
            format_image_age(now - chrono::Duration::days(23), now),
            "23 days ago"
        );
    }

    #[test]
    fn stale_default_image_hint_only_past_the_threshold() {
        let now = chrono::Utc::now();
        assert_eq!(
            stale_default_image_hint(now - chrono::Duration::days(STALE_IMAGE_AFTER_DAYS), now),
            None
        );
        let hint = stale_default_image_hint(
            now - chrono::Duration::days(STALE_IMAGE_AFTER_DAYS + 1),
            now,
        )
        .expect("stale image should produce a hint");
        assert!(hint.contains("15 days ago"), "{hint}");
        assert!(
            hint.contains("`stashbase agent docker build --force`"),
            "{hint}"
        );
    }

    #[test]
    fn parse_agent_cli_versions_reads_both_tools() {
        assert_eq!(
            parse_agent_cli_versions("2.1.295 (Claude Code)\ncodex-cli 0.162.0\n"),
            AgentCliVersions {
                claude: Some("2.1.295".to_owned()),
                codex: Some("0.162.0".to_owned()),
            }
        );
    }

    #[test]
    fn parse_agent_cli_versions_tolerates_a_missing_tool() {
        assert_eq!(
            parse_agent_cli_versions("codex-cli 0.162.0\n"),
            AgentCliVersions {
                claude: None,
                codex: Some("0.162.0".to_owned()),
            }
        );
    }

    #[test]
    fn docker_build_args_reuse_the_cache_without_refresh() {
        assert_eq!(
            docker_build_args(&AgentImageSource::Default, "t", false),
            ["build", "-t", "t"]
        );
    }

    #[test]
    fn docker_build_args_refresh_pulls_and_busts_the_agent_cli_layer() {
        let args = docker_build_args(&AgentImageSource::Default, "t", true);
        assert!(args.contains(&"--pull".to_owned()));
        let bust = args
            .iter()
            .position(|arg| arg == "--build-arg")
            .map(|index| &args[index + 1])
            .expect("a cache-bust build arg");
        assert!(bust.starts_with(&format!("{AGENT_CLI_CACHEBUST_ARG}=")));
        // A fresh value every time, or the cache would still hit.
        assert_ne!(
            args,
            docker_build_args(&AgentImageSource::Default, "t", true)
        );
    }

    #[test]
    fn docker_build_args_refresh_only_pulls_for_a_custom_dockerfile() {
        let source = AgentImageSource::Dockerfile(std::path::PathBuf::from("Dockerfile"));
        assert_eq!(
            docker_build_args(&source, "t", true),
            ["build", "-t", "t", "--pull"]
        );
    }

    #[test]
    fn sandbox_dockerfile_clears_the_node_base_entrypoint() {
        assert!(SANDBOX_DOCKERFILE
            .lines()
            .any(|line| line.trim() == "ENTRYPOINT []"));
    }

    #[test]
    fn agent_image_source_defaults_when_neither_field_is_set() {
        assert_eq!(
            AgentImageSource::from_profile(None, None),
            AgentImageSource::Default
        );
    }

    #[test]
    fn agent_image_source_prefers_image_over_dockerfile() {
        // Profile validation rejects setting both, but resolution still
        // needs a defined priority for defense in depth.
        assert_eq!(
            AgentImageSource::from_profile(Some("myorg/img:tag"), Some("./custom.Dockerfile")),
            AgentImageSource::Image("myorg/img:tag".to_owned())
        );
    }

    #[test]
    fn agent_image_source_image_tag_uses_the_reference_directly() {
        let source = AgentImageSource::from_profile(Some("myorg/img:tag"), None);
        assert_eq!(source.image_tag(), "myorg/img:tag");
    }

    #[test]
    fn agent_image_source_default_tag_is_the_builtin_image() {
        assert_eq!(AgentImageSource::Default.image_tag(), DEFAULT_SANDBOX_IMAGE);
    }

    #[test]
    fn agent_image_source_dockerfile_tag_is_deterministic_for_the_same_path() {
        let a = AgentImageSource::from_profile(None, Some("./docker/agent-sandbox/Dockerfile"));
        let b = AgentImageSource::from_profile(None, Some("./docker/agent-sandbox/Dockerfile"));
        assert_eq!(a.image_tag(), b.image_tag());
        assert!(a.image_tag().starts_with("stashbase/agent-sandbox-custom:"));
    }

    #[test]
    fn agent_image_source_dockerfile_tag_differs_for_different_paths() {
        let a = AgentImageSource::from_profile(None, Some("./docker/agent-sandbox/Dockerfile"));
        let b = AgentImageSource::from_profile(None, Some("./Cargo.toml"));
        assert_ne!(a.image_tag(), b.image_tag());
    }

    #[test]
    fn a_plain_image_reference_is_always_reported_as_already_available() {
        // No local build is possible for an image reference — `docker run`
        // pulls it automatically, same as any ordinary invocation.
        let source = AgentImageSource::Image("myorg/img:tag".to_owned());
        assert!(sandbox_image_exists(&source));
    }

    #[test]
    fn building_a_plain_image_reference_is_rejected() {
        let source = AgentImageSource::Image("myorg/img:tag".to_owned());
        let error =
            build_sandbox_image(&source, false).expect_err("nothing to build for an image ref");
        assert!(error.contains("nothing to build"));
    }

    #[test]
    fn sandbox_image_lifecycle_when_docker_available() {
        let _guard = docker_daemon_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if docker_enforcement_error().is_some() {
            eprintln!("skipping: Docker not available in this environment");
            return;
        }
        // Only build when missing (always the case on a fresh CI runner): a
        // cached rebuild over a developer's existing image re-tags `:latest`
        // to whatever install layer Docker cached first, silently undoing a
        // `agent docker build --force` that pulled newer agent CLIs.
        if !sandbox_image_exists(&AgentImageSource::Default) {
            build_sandbox_image(&AgentImageSource::Default, false)
                .expect("building the embedded Dockerfile should succeed");
        }
        assert!(sandbox_image_exists(&AgentImageSource::Default));
    }

    #[test]
    fn docker_binary_lookup_matches_which_docker() {
        let expected = std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|dir| dir.join("docker").is_file())
        });
        assert_eq!(docker_binary_available(), expected);
    }

    #[test]
    fn proxy_bind_and_container_host_differ_on_docker_desktop_platforms() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let bind_host = proxy_bind_host(&network);
        let container_host = proxy_container_host(&network);
        // Docker Desktop (macOS and Windows) runs containers inside a VM,
        // so the host process can't bind to the bridge network's gateway
        // address at all — only native Linux Docker can.
        if cfg!(target_os = "macos") || cfg!(target_os = "windows") {
            assert_eq!(bind_host, "127.0.0.1");
            assert_eq!(container_host, "host.docker.internal");
        } else {
            assert_eq!(bind_host, "172.30.0.1");
            assert_eq!(container_host, "172.30.0.1");
        }
    }

    #[test]
    fn rewrite_proxy_urls_replaces_only_known_proxy_keys() {
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert("HTTPS_PROXY".to_owned(), "http://127.0.0.1:9999".to_owned());
        env_vars.insert("STASHBASE_GH_TOKEN".to_owned(), "127.0.0.1".to_owned());

        let rewritten =
            rewrite_proxy_urls_for_container(&env_vars, "127.0.0.1", "host.docker.internal");

        assert_eq!(rewritten["HTTPS_PROXY"], "http://host.docker.internal:9999");
        // A placeholder that happens to contain the bind host as a
        // substring must not be rewritten — only known proxy-URL keys are.
        assert_eq!(rewritten["STASHBASE_GH_TOKEN"], "127.0.0.1");
    }

    #[test]
    fn agent_hook_shim_is_mounted_only_when_the_route_is_served() {
        let mut without = Vec::new();
        append_agent_hook_shim_mount(&mut without, &std::collections::HashMap::new()).unwrap();
        assert!(without.is_empty());

        let env_vars = std::collections::HashMap::from([(
            crate::handlers::run::proxy::AGENT_HOOK_URL_ENV.to_owned(),
            "http://host.docker.internal:1/__stashbase/agent-hook".to_owned(),
        )]);
        let mut with = Vec::new();
        append_agent_hook_shim_mount(&mut with, &env_vars).unwrap();

        assert_eq!(with[0], "-v");
        assert!(
            with[1].ends_with(":/usr/local/bin/stashbase:ro"),
            "{}",
            with[1]
        );
        let source = with[1].trim_end_matches(":/usr/local/bin/stashbase:ro");
        assert_eq!(std::fs::read_to_string(source).unwrap(), AGENT_HOOK_SHIM);
    }

    #[cfg(unix)]
    fn run_shim(args: &[&str], env: &[(&str, &str)], with_curl: bool) -> (i32, String) {
        use std::os::unix::fs::PermissionsExt;

        let bin =
            std::env::temp_dir().join(format!("stashbase-shim-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&bin).unwrap();
        if with_curl {
            let curl = bin.join("curl");
            std::fs::write(
                &curl,
                "#!/bin/sh\necho \"curl $*\"\nexit ${FAKE_CURL_EXIT:-0}\n",
            )
            .unwrap();
            std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(AGENT_HOOK_SHIM)
            .arg("stashbase")
            .args(args)
            .env_clear()
            .env("PATH", &bin)
            .envs(env.iter().copied())
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&bin);
        let text = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        (output.status.code().unwrap(), text)
    }

    #[cfg(unix)]
    const SHIM_ENV: [(&str, &str); 2] = [
        (
            "STASHBASE_AGENT_HOOK_URL",
            "http://h:1/__stashbase/agent-hook",
        ),
        ("STASHBASE_HOOK_BROKER_TOKEN", "t"),
    ];

    #[cfg(unix)]
    #[test]
    fn agent_hook_shim_forwards_to_the_broker() {
        let (code, out) = run_shim(&["agent", "hooks"], &SHIM_ENV, true);

        assert_eq!(code, 0, "{out}");
        assert!(out.contains("http://h:1/__stashbase/agent-hook"), "{out}");
        assert!(out.contains("Authorization: Bearer t"), "{out}");
    }

    #[cfg(unix)]
    #[test]
    fn agent_hook_shim_blocks_when_the_broker_fails_or_is_missing() {
        let mut failing = SHIM_ENV.to_vec();
        failing.push(("FAKE_CURL_EXIT", "22"));
        assert_eq!(run_shim(&["agent", "hooks"], &failing, true).0, 2);
        assert_eq!(run_shim(&["agent", "hooks"], &[], true).0, 2);
        assert_eq!(run_shim(&["agent", "hooks"], &SHIM_ENV, false).0, 2);
    }

    #[cfg(unix)]
    #[test]
    fn agent_hook_shim_refuses_other_commands() {
        let (code, out) = run_shim(&["scan", "staged"], &SHIM_ENV, true);

        assert_eq!(code, 1, "{out}");
        assert!(!out.contains("curl"), "{out}");
    }

    #[test]
    fn rewrite_proxy_urls_rewrites_the_scan_broker_url() {
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert(
            crate::handlers::run::proxy::SCAN_BROKER_URL_ENV.to_owned(),
            "http://127.0.0.1:9999/__stashbase/scan".to_owned(),
        );

        let rewritten =
            rewrite_proxy_urls_for_container(&env_vars, "127.0.0.1", "host.docker.internal");

        assert_eq!(
            rewritten[crate::handlers::run::proxy::SCAN_BROKER_URL_ENV],
            "http://host.docker.internal:9999/__stashbase/scan"
        );
    }

    #[test]
    fn rewrite_proxy_urls_is_a_no_op_when_hosts_match() {
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert(
            "HTTPS_PROXY".to_owned(),
            "http://172.30.0.1:9999".to_owned(),
        );
        let rewritten = rewrite_proxy_urls_for_container(&env_vars, "172.30.0.1", "172.30.0.1");
        assert_eq!(rewritten, env_vars);
    }

    #[test]
    fn run_network_names_are_unique_per_call_without_a_session_id() {
        let first = generate_run_network_name(None);
        let second = generate_run_network_name(None);
        assert_ne!(first, second);
        assert!(first.starts_with("stashbase-agent-run-"));
    }

    #[test]
    fn run_network_name_uses_the_session_id_when_given() {
        // Naming the network after the run's own session id (rather than an
        // unrelated random UUID) lets a stray container/network left behind
        // after a crash be traced back to the "Agent session"/"Audit
        // session" id already shown for that run.
        let name = generate_run_network_name(Some("ags_test123"));
        assert_eq!(name, "stashbase-agent-run-ags_test123");
    }

    #[test]
    fn run_network_name_falls_back_to_a_uuid_for_an_empty_session_id() {
        let first = generate_run_network_name(Some(""));
        let second = generate_run_network_name(Some(""));
        assert_ne!(first, second);
    }

    #[test]
    fn extract_gateway_parses_docker_network_inspect_output() {
        let inspect_json =
            r#"[{"IPAM":{"Config":[{"Subnet":"172.30.0.0/16","Gateway":"172.30.0.1"}]}}]"#;
        let gateway = extract_gateway_from_inspect(inspect_json).unwrap();
        assert_eq!(gateway, "172.30.0.1");
    }

    #[test]
    fn extract_gateway_errors_on_missing_gateway() {
        let inspect_json = r#"[{"IPAM":{"Config":[{"Subnet":"172.30.0.0/16"}]}}]"#;
        assert!(extract_gateway_from_inspect(inspect_json).is_err());
    }

    #[test]
    fn create_and_remove_run_network_round_trips_when_docker_available() {
        let _guard = docker_daemon_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if docker_enforcement_error().is_some() {
            eprintln!("skipping: Docker not available in this environment");
            return;
        }
        let network = create_run_network(None).expect("network should be created");
        assert!(!network.gateway_ip.is_empty());
        remove_run_network(&network).expect("network should be removed");
    }

    #[test]
    fn list_run_networks_finds_a_network_and_extracts_its_session_id_when_docker_available() {
        let _guard = docker_daemon_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if docker_enforcement_error().is_some() {
            eprintln!("skipping: Docker not available in this environment");
            return;
        }
        let session_id = format!("ags_listtest{}", uuid::Uuid::new_v4().simple());
        let network = create_run_network(Some(&session_id)).expect("network should be created");

        let found = list_run_networks()
            .expect("listing should succeed")
            .into_iter()
            .find(|entry| entry.name == network.name);
        let entry = found.expect("the just-created network should be in the listing");
        assert_eq!(entry.session_id.as_deref(), Some(session_id.as_str()));
        assert!(!entry.created_at.is_empty());

        remove_run_network(&network).expect("network should be removed");
        let still_listed = list_run_networks()
            .expect("listing should succeed")
            .into_iter()
            .any(|entry| entry.name == network.name);
        assert!(!still_listed, "removed network should no longer be listed");
    }

    #[test]
    fn remove_run_network_succeeds_even_with_a_still_running_container() {
        let _guard = docker_daemon_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if docker_enforcement_error().is_some() {
            eprintln!("skipping: Docker not available in this environment");
            return;
        }
        ensure_default_sandbox_image_for_tests();
        let network = create_run_network(None).expect("network should be created");
        // Start a long-running container on this network with the same
        // name `docker_run_command` would give it, without `--rm`, so it
        // is still attached when teardown runs — reproducing the "network
        // has active endpoints" failure this function exists to avoid.
        let start = std::process::Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &network.name,
                "--network",
                &network.name,
                DEFAULT_SANDBOX_IMAGE,
                "sleep",
                "300",
            ])
            .output()
            .expect("docker run should execute");
        assert!(
            start.status.success(),
            "failed to start test container: {}",
            String::from_utf8_lossy(&start.stderr)
        );
        remove_run_network(&network)
            .expect("network removal should succeed by stopping the still-running container first");
    }

    #[test]
    fn netns_holder_name_is_derived_from_network_name() {
        let network = DockerRunNetwork {
            name: "stashbase-agent-run-abc123".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        assert_eq!(
            netns_holder_name(&network),
            "stashbase-agent-run-abc123-netns-holder"
        );
    }

    #[test]
    fn parse_proxy_host_port_reads_https_proxy() {
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert(
            "HTTPS_PROXY".to_owned(),
            "http://host.docker.internal:54321".to_owned(),
        );
        let (host, port) = parse_proxy_host_port(&env_vars).unwrap();
        assert_eq!(host, "host.docker.internal");
        assert_eq!(port, "54321");
    }

    #[test]
    fn parse_proxy_host_port_falls_back_to_http_proxy() {
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert("HTTP_PROXY".to_owned(), "http://172.17.0.1:9999".to_owned());
        let (host, port) = parse_proxy_host_port(&env_vars).unwrap();
        assert_eq!(host, "172.17.0.1");
        assert_eq!(port, "9999");
    }

    #[test]
    fn parse_proxy_host_port_returns_none_when_absent() {
        let env_vars = std::collections::HashMap::new();
        assert!(parse_proxy_host_port(&env_vars).is_none());
    }

    #[test]
    fn netns_holder_blocks_direct_egress_but_allows_proxy_when_docker_available() {
        let _guard = docker_daemon_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if docker_enforcement_error().is_some() {
            eprintln!("skipping: Docker not available in this environment");
            return;
        }
        ensure_default_sandbox_image_for_tests();
        let network = create_run_network(None).expect("network should be created");

        // A tiny host-side listener the holder's firewall rule should allow
        // through (simulating the credential proxy).
        // Short name: DNS labels cap out at 63 characters, and
        // `network.name` (already `stashbase-agent-run-<uuid>`) plus a
        // suffix would exceed that, making it unresolvable — a test
        // artifact only, real usage never resolves container names.
        let listener_container = format!("listener-{}", uuid::Uuid::new_v4().simple());
        let listen = std::process::Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &listener_container,
                "--network",
                &network.name,
                DEFAULT_SANDBOX_IMAGE,
                "node",
                "-e",
                "require('http').createServer((_, response) => response.end('ok')).listen(18234)",
            ])
            .output()
            .expect("docker run should execute");
        assert!(listen.status.success());
        // Give the listener a moment to bind before anything tries to
        // reach it.
        std::thread::sleep(std::time::Duration::from_millis(500));

        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert(
            "HTTPS_PROXY".to_owned(),
            format!("http://{listener_container}:18234"),
        );
        let holder_result = start_netns_holder(&network, &env_vars);
        let cleanup = || {
            stop_container_if_running(&listener_container);
            let _ = remove_run_network(&network);
        };
        if let Err(error) = holder_result {
            cleanup();
            panic!("start_netns_holder failed: {error}");
        }

        let holder_name = netns_holder_name(&network);
        let allowed = std::process::Command::new("docker")
            .args([
                "exec",
                &holder_name,
                "curl",
                "-s",
                "-m",
                "5",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                &format!("http://{listener_container}:18234/"),
            ])
            .output();
        let blocked = std::process::Command::new("docker")
            .args([
                "exec",
                &holder_name,
                "curl",
                "-s",
                "-m",
                "5",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "https://example.com",
            ])
            .output();
        // DNS must not be a data-exfiltration side channel: Docker's
        // embedded resolver forwards unresolved lookups via the host's own
        // DNS stack, entirely outside this container's network namespace
        // — no iptables rule inside the container can see, let alone
        // block, that traffic. The only real fix is disabling upstream
        // forwarding at the source (`--dns 0.0.0.0` on the holder, which
        // the agent inherits) — assert that's actually working, not just
        // that the firewall rule exists.
        let dns_lookup = std::process::Command::new("docker")
            .args(["exec", &holder_name, "getent", "hosts", "example.com"])
            .output();

        cleanup();

        let allowed = allowed.expect("docker exec should run");
        let blocked = blocked.expect("docker exec should run");
        let dns_lookup = dns_lookup.expect("docker exec should run");
        assert_eq!(
            String::from_utf8_lossy(&allowed.stdout),
            "200",
            "the proxy-equivalent listener should be reachable through the firewall"
        );
        assert_eq!(
            String::from_utf8_lossy(&blocked.stdout),
            "000",
            "a direct request to an arbitrary host should be blocked by the firewall"
        );
        assert!(
            !dns_lookup.status.success(),
            "an external hostname must not resolve at all — a successful lookup here means \
             Docker's embedded DNS resolver is still forwarding queries upstream, which is a \
             data-exfiltration channel no container-level firewall rule can block"
        );
    }

    #[test]
    fn docker_run_command_mounts_cwd_and_sets_env_with_no_denied_paths() {
        let network = DockerRunNetwork {
            name: "test-network".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert(
            "HTTPS_PROXY".to_owned(),
            "https://172.30.0.1:9999".to_owned(),
        );

        let (program, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &env_vars,
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();

        assert_eq!(program, "docker");
        assert!(args.contains(&"run".to_owned()));
        assert!(args.contains(&"--rm".to_owned()));
        assert!(args.contains(&"--network".to_owned()));
        assert!(args.contains(&"test-network".to_owned()));
        assert!(args.contains(&"-e".to_owned()));
        assert!(args.contains(&"HTTPS_PROXY=https://172.30.0.1:9999".to_owned()));
        assert!(args.contains(&DEFAULT_SANDBOX_IMAGE.to_owned()));
        assert_eq!(args[args.len() - 2], DEFAULT_SANDBOX_IMAGE);
        assert_eq!(args[args.len() - 1], "claude");
    }

    #[test]
    fn docker_run_command_mounts_cwd_readwrite_when_no_deny_paths() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        let cwd = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(args.contains(&"-v".to_owned()));
        let mount_index = args.iter().position(|arg| arg == "-v").unwrap();
        assert_eq!(args[mount_index + 1], format!("{cwd}:{cwd}"));
    }

    #[test]
    fn docker_run_command_shadow_mounts_nested_deny_read_path_as_tmpfs() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let cwd = std::env::current_dir().unwrap();
        let nested = cwd.join(".git").to_string_lossy().into_owned();
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            std::slice::from_ref(&nested),
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        assert!(args.contains(&"--tmpfs".to_owned()));
        let tmpfs_index = args.iter().position(|arg| arg == "--tmpfs").unwrap();
        assert_eq!(args[tmpfs_index + 1], nested);
    }

    #[cfg(unix)]
    #[test]
    fn docker_run_command_shadow_mounts_each_glob_match_in_the_cwd() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let cwd = std::env::temp_dir().join(format!(
            "stashbase-docker-glob-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(cwd.join("certs")).unwrap();
        std::fs::write(cwd.join("a.pem"), b"").unwrap();
        std::fs::write(cwd.join("certs/b.pem"), b"").unwrap();
        std::fs::write(cwd.join("notes.txt"), b"").unwrap();
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &cwd,
            None,
            &["**/*.pem".to_owned()],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        let shadow = blocked_shadow_file_path().unwrap();
        for file in ["a.pem", "certs/b.pem"] {
            let target = cwd.join(file).to_string_lossy().into_owned();
            assert!(
                args.contains(&format!("{shadow}:{target}:ro")),
                "missing shadow mount for {target}"
            );
        }
        assert!(!args.iter().any(|arg| arg.contains("notes.txt")));
        let _ = std::fs::remove_dir_all(cwd);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_blocked_file_creates_and_restores_mode_000() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "stashbase-blocked-file-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocked");
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        // Created fresh: empty and unreadable.
        ensure_blocked_file(&path).unwrap();
        assert_eq!(mode(&path), 0);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);

        // Loosened by something else: tightened back on the next call.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        ensure_blocked_file(&path).unwrap();
        assert_eq!(mode(&path), 0);

        // Already correct: left as is, no error.
        ensure_blocked_file(&path).unwrap();
        assert_eq!(mode(&path), 0);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn docker_run_command_shadow_mounts_nested_deny_read_file_as_empty_regular_file_bind() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let cwd = std::env::current_dir().unwrap();
        // Cargo.toml is a real file (not a directory) inside this repo's
        // cwd — `--tmpfs` on a file target fails container creation
        // outright ("not a directory"), so a denied file must be shadowed
        // with a read-only bind mount of an empty regular file instead —
        // not `/dev/null`: that hides content fine, but as a character
        // device it confuses tooling (and agents) that expect a regular
        // file at that path (`ls -l` shows `crw-rw-rw-`, `stat()` disagrees
        // with a normal file).
        let nested = cwd.join("Cargo.toml").to_string_lossy().into_owned();
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            std::slice::from_ref(&nested),
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        assert!(!args.contains(&"--tmpfs".to_owned()));
        let expected_source = blocked_shadow_file_path().unwrap();
        let mount = args
            .windows(2)
            .find(|pair| pair[0] == "-v" && pair[1] == format!("{expected_source}:{nested}:ro"))
            .unwrap_or_else(|| {
                panic!("expected a blocked-regular-file bind mount for the denied file")
            });
        assert_eq!(mount[1], format!("{expected_source}:{nested}:ro"));
        // And it really is a regular file, not /dev/null or any other
        // special device — this is the whole point of the fix.
        assert!(PathBuf::from(&expected_source).is_file());
        assert!(!PathBuf::from(&expected_source).metadata().unwrap().is_dir());
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            let file_type = PathBuf::from(&expected_source)
                .metadata()
                .unwrap()
                .file_type();
            assert!(!file_type.is_char_device());
            assert!(!file_type.is_block_device());
        }
        // Unreadable, so reading the denied file inside the container fails
        // with "Permission denied" instead of looking empty.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = PathBuf::from(&expected_source)
                .metadata()
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0);
        }
    }

    #[test]
    fn docker_run_command_shadow_mounts_nested_deny_write_path_readonly() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let cwd = std::env::current_dir().unwrap();
        let nested = cwd.join("Cargo.lock").to_string_lossy().into_owned();
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            std::slice::from_ref(&nested),
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        let nested_mount = args
            .windows(2)
            .find(|pair| pair[0] == "-v" && pair[1].starts_with(&format!("{nested}:")))
            .unwrap_or_else(|| panic!("no -v mount found for nested path {nested}"));
        assert_eq!(nested_mount[1], format!("{nested}:{nested}:ro"));
    }

    #[test]
    fn docker_run_command_skips_mounts_for_nonexistent_denied_paths() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let cwd = std::env::current_dir().unwrap();
        let missing = cwd
            .join("definitely-missing-denied-path")
            .to_string_lossy()
            .into_owned();
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            std::slice::from_ref(&missing),
            std::slice::from_ref(&missing),
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        assert!(
            !args.iter().any(|arg| arg.contains(&missing)),
            "nonexistent denied path must not be mounted: {args:?}"
        );
    }

    #[test]
    fn docker_run_command_mounts_cwd_readonly_when_cwd_itself_is_denied_write() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let cwd = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            std::slice::from_ref(&cwd),
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        let mount_index = args.iter().position(|arg| arg == "-v").unwrap();
        assert_eq!(args[mount_index + 1], format!("{cwd}:{cwd}:ro"));
        // The cwd mount plus the persistent home volume mount — no extra
        // shadow mount, since the cwd mount itself is already read-only.
        assert_eq!(args.iter().filter(|arg| *arg == "-v").count(), 2);
    }

    /// A throwaway repo under the system temp dir with its own repo-local
    /// git identity, distinct from anything a host's global config sets.
    fn repo_with_local_git_identity() -> std::path::PathBuf {
        use crate::handlers::run::worktree::test_support::git;
        let repo = std::env::temp_dir().join(format!(
            "stashbase-identity-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        git(&repo, &["config", "user.name", "Repo Local Name"]);
        git(
            &repo,
            &["config", "user.email", "repo-local@example.invalid"],
        );
        repo
    }

    /// Runs [`git_config_command`] against `global_config` as the global
    /// config file with system config disabled, so the result never depends
    /// on the machine's real ~/.gitconfig or /etc/gitconfig.
    fn git_config_with_global(dir: &Path, key: &str, global_config: &str) -> Option<String> {
        let global = std::env::temp_dir().join(format!(
            "stashbase-identity-gitconfig-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::write(&global, global_config).unwrap();
        let mut command = git_config_command(dir, key);
        command
            .env("GIT_CONFIG_GLOBAL", &global)
            .env("GIT_CONFIG_NOSYSTEM", "1");
        let value = read_git_config(command);
        std::fs::remove_file(&global).unwrap();
        value
    }

    #[test]
    fn git_config_prefers_repo_local_value_over_global() {
        let repo = repo_with_local_git_identity();
        let value = git_config_with_global(&repo, "user.name", "[user]\n\tname = Global Name\n");
        std::fs::remove_dir_all(&repo).unwrap();
        assert_eq!(value.as_deref(), Some("Repo Local Name"));
    }

    #[test]
    fn git_config_falls_back_to_global_without_repo_local_value() {
        use crate::handlers::run::worktree::test_support::git;
        let repo = std::env::temp_dir().join(format!(
            "stashbase-identity-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        let value = git_config_with_global(
            &repo,
            "user.email",
            "[user]\n\temail = global@example.invalid\n",
        );
        std::fs::remove_dir_all(&repo).unwrap();
        assert_eq!(value.as_deref(), Some("global@example.invalid"));
    }

    #[test]
    fn git_config_applies_global_include_if_matching_workdir() {
        use crate::handlers::run::worktree::test_support::git;
        let base = std::env::temp_dir().join(format!(
            "stashbase-identity-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let repo = base.join("work").join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        // `gitdir:` matches the resolved path, so canonicalize to survive
        // a symlinked temp dir (macOS /var -> /private/var) or a Windows
        // 8.3 short name. Gitconfig values read backslashes as escapes, so
        // hand git forward slashes and no `\\?\` verbatim prefix.
        let gitconfig_path = |path: &Path| {
            let path = path.to_string_lossy().replace('\\', "/");
            path.strip_prefix("//?/").map(str::to_owned).unwrap_or(path)
        };
        let work = std::fs::canonicalize(base.join("work")).unwrap();
        let include = base.join("work.gitconfig");
        std::fs::write(&include, "[user]\n\temail = work@example.invalid\n").unwrap();
        let value = git_config_with_global(
            &repo,
            "user.email",
            &format!(
                "[user]\n\temail = personal@example.invalid\n\
                 [includeIf \"gitdir/i:{}/\"]\n\tpath = {}\n",
                gitconfig_path(&work),
                gitconfig_path(&include)
            ),
        );
        std::fs::remove_dir_all(&base).unwrap();
        assert_eq!(value.as_deref(), Some("work@example.invalid"));
    }

    #[test]
    fn git_config_returns_none_when_unset_everywhere() {
        let dir = std::env::temp_dir().join(format!(
            "stashbase-identity-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let value = git_config_with_global(&dir, "user.name", "");
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(value, None);
    }

    #[test]
    fn host_git_identity_reads_main_repo_identity_from_worktree() {
        use crate::handlers::run::worktree::test_support::git;
        let repo = repo_with_local_git_identity();
        git(&repo, &["commit", "-q", "--allow-empty", "-m", "init"]);
        let worktree = repo.with_file_name(format!(
            "{}-wt",
            repo.file_name().unwrap().to_string_lossy()
        ));
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                &worktree.to_string_lossy(),
                "-b",
                "wt",
            ],
        );
        let vars = host_git_identity_env_vars(&worktree);
        std::fs::remove_dir_all(&worktree).unwrap();
        std::fs::remove_dir_all(&repo).unwrap();
        assert_eq!(
            vars.get("GIT_AUTHOR_NAME").map(String::as_str),
            Some("Repo Local Name")
        );
        assert_eq!(
            vars.get("GIT_COMMITTER_EMAIL").map(String::as_str),
            Some("repo-local@example.invalid")
        );
    }

    #[test]
    fn docker_run_command_forwards_repo_local_git_identity_over_global() {
        let repo = repo_with_local_git_identity();
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &repo,
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        std::fs::remove_dir_all(&repo).unwrap();
        assert!(args.contains(&"GIT_AUTHOR_NAME=Repo Local Name".to_owned()));
        assert!(args.contains(&"GIT_COMMITTER_NAME=Repo Local Name".to_owned()));
        assert!(args.contains(&"GIT_AUTHOR_EMAIL=repo-local@example.invalid".to_owned()));
        assert!(args.contains(&"GIT_COMMITTER_EMAIL=repo-local@example.invalid".to_owned()));
    }

    #[test]
    fn docker_run_command_lets_caller_env_vars_override_host_git_identity() {
        let repo = repo_with_local_git_identity();
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert("GIT_AUTHOR_NAME".to_owned(), "Explicit Override".to_owned());
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &repo,
            None,
            &[],
            &[],
            &env_vars,
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        std::fs::remove_dir_all(&repo).unwrap();
        assert!(args.contains(&"GIT_AUTHOR_NAME=Explicit Override".to_owned()));
        assert_eq!(
            args.iter()
                .filter(|arg| arg.starts_with("GIT_AUTHOR_NAME="))
                .count(),
            1
        );
    }

    #[test]
    fn docker_run_command_mounts_ca_bundle_file_not_its_directory() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        // A hardcoded Unix-style literal here (e.g. `/tmp/...`) is not
        // actually absolute under Windows path semantics — `PathBuf::
        // is_absolute()` is platform-aware, and the check this test
        // exercises is real production logic, not something to special-
        // case for tests. Build a path that's genuinely absolute on
        // whatever platform this test runs on instead.
        let ca_dir = std::env::temp_dir().join("stashbase-ca-test");
        let ca_path = ca_dir.join("ca.pem").to_string_lossy().into_owned();
        let ca_dir = ca_dir.to_string_lossy().into_owned();
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert("SSL_CERT_FILE".to_owned(), ca_path.clone());
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &env_vars,
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        // Must mount only the exact file — mounting its parent directory
        // would expose every other file in it (other processes' temp
        // files, other agent runs' audit/revocation state) to the
        // container, defeating the filesystem allow-list.
        assert!(args.contains(&format!("{ca_path}:{ca_path}:ro")));
        assert!(!args
            .iter()
            .any(|arg| *arg == format!("{ca_dir}:{ca_dir}:ro")));
    }

    #[test]
    fn docker_run_command_refuses_ca_bundle_path_at_filesystem_root() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert("SSL_CERT_FILE".to_owned(), "/".to_owned());
        let result = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &env_vars,
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        );
        assert!(result.is_err());
    }

    #[test]
    fn docker_run_command_refuses_non_absolute_ca_bundle_path() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert("SSL_CERT_FILE".to_owned(), "ca.pem".to_owned());
        let result = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &env_vars,
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        );
        assert!(result.is_err());
    }

    #[test]
    fn docker_run_command_names_the_container_after_the_network() {
        let network = DockerRunNetwork {
            name: "stashbase-agent-run-some-uuid".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        let name_index = args.iter().position(|arg| arg == "--name").unwrap();
        assert_eq!(args[name_index + 1], network.name);
    }

    #[test]
    fn mcp_server_containers_are_named_labeled_and_run_the_server() {
        let network = DockerRunNetwork {
            name: "stashbase-agent-run-some-uuid".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let env =
            std::collections::HashMap::from([("DEMO_SETTING".to_owned(), "hello".to_owned())]);
        let (program, args, name_index) = docker_mcp_server_command(
            "github",
            "npx",
            &["-y".to_owned(), "server-github".to_owned()],
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &env,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(program, "docker");
        assert_eq!(args[name_index - 1], "--name");
        assert_eq!(args[name_index], format!("{}-mcp-github", network.name));
        let label = args.iter().position(|arg| arg == "--label").unwrap();
        assert_eq!(
            args[label + 1],
            format!("{MCP_SERVER_RUN_LABEL}={}", network.name)
        );
        assert!(args.contains(&"-i".to_owned()) && !args.contains(&"-t".to_owned()));
        assert!(args.contains(&"DEMO_SETTING=hello".to_owned()));
        assert!(args.contains(&format!("container:{}", netns_holder_name(&network))));
        let image = args
            .iter()
            .position(|arg| arg == DEFAULT_SANDBOX_IMAGE)
            .unwrap();
        assert_eq!(args[image + 1..], ["npx", "-y", "server-github"]);
    }

    #[test]
    fn the_agent_container_gets_the_mcp_stand_in_and_broker_file() {
        use crate::handlers::run::mcp_stdio::{MCP_BROKER_TOKEN_ENV, MCP_BROKER_URL_ENV};
        let network = DockerRunNetwork {
            name: format!("stashbase-agent-run-test-{}", uuid::Uuid::new_v4()),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let env = std::collections::HashMap::from([
            (
                MCP_BROKER_URL_ENV.to_owned(),
                "http://10.0.0.1:9/__stashbase/mcp".to_owned(),
            ),
            (MCP_BROKER_TOKEN_ENV.to_owned(), "t0k".to_owned()),
        ]);
        let (_, args) = docker_run_command(
            "codex",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &env,
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        let mounts = args
            .windows(2)
            .filter(|pair| pair[0] == "-v")
            .map(|pair| pair[1].clone())
            .collect::<Vec<_>>();
        assert!(mounts
            .iter()
            .any(|mount| mount.ends_with(":/usr/local/bin/stashbase:ro")));
        assert!(mounts
            .iter()
            .any(|mount| mount.ends_with(&format!(":{MCP_CONNECT_SCRIPT_PATH}:ro"))));
        let broker = mounts
            .iter()
            .find(|mount| mount.ends_with(&format!(":{MCP_BROKER_FILE}:ro")))
            .unwrap();
        let host_path = broker.trim_end_matches(&format!(":{MCP_BROKER_FILE}:ro"));
        assert_eq!(
            std::fs::read_to_string(host_path).unwrap(),
            "http://10.0.0.1:9/__stashbase/mcp\nt0k\n"
        );
        let _ = std::fs::remove_file(host_path);
    }

    #[cfg(unix)]
    #[test]
    fn the_stand_in_scripts_parse() {
        for (shell, script) in [("sh", AGENT_HOOK_SHIM), ("bash", MCP_CONNECT_SCRIPT)] {
            let status = std::process::Command::new(shell)
                .args(["-n", "-c", script])
                .status()
                .unwrap();
            assert!(status.success(), "{shell} rejects its stand-in");
        }
    }

    #[test]
    fn docker_run_command_always_passes_interactive_stdin_flag() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        assert!(args.contains(&"-i".to_owned()));
        assert!(!args.contains(&"-t".to_owned()));
    }

    #[test]
    fn terminal_identity_env_args_forwards_terminal_vars_set_on_host() {
        let host_env = |key: &str| match key {
            "TERM" => Some("xterm-256color".to_owned()),
            "TERM_PROGRAM" => Some("ghostty".to_owned()),
            "LC_TERMINAL" => Some("iTerm2".to_owned()),
            _ => None,
        };
        let args = terminal_identity_env_args(&std::collections::HashMap::new(), host_env);
        assert_eq!(
            args,
            vec![
                "-e",
                "TERM=xterm-256color",
                "-e",
                "TERM_PROGRAM=ghostty",
                "-e",
                "LC_TERMINAL=iTerm2",
            ]
        );
    }

    #[test]
    fn terminal_identity_env_args_lets_caller_env_vars_win() {
        let host_env = |_: &str| Some("host-value".to_owned());
        let env_vars = std::collections::HashMap::from([(
            "TERM_PROGRAM".to_owned(),
            "profile-value".to_owned(),
        )]);
        let args = terminal_identity_env_args(&env_vars, host_env);
        assert!(!args.iter().any(|arg| arg.starts_with("TERM_PROGRAM=")));
        assert!(args.contains(&"TERM_PROGRAM_VERSION=host-value".to_owned()));
    }

    #[test]
    fn docker_run_command_adds_pty_flag_only_when_stdin_is_a_terminal() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            true,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        assert!(args.contains(&"-t".to_owned()));
    }

    #[test]
    fn docker_run_command_mounts_persistent_home_volume_and_sets_home() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        assert!(args.contains(&format!("{PERSISTENT_HOME_VOLUME}:{CONTAINER_HOME}")));
        assert!(args.contains(&format!("HOME={CONTAINER_HOME}")));
        assert!(args.contains(&"STASHBASE_SANDBOX=1".to_owned()));
    }

    #[test]
    fn normalize_isolated_path_accepts_relative_dirs_and_strips_decoration() {
        assert_eq!(
            normalize_isolated_path("node_modules").unwrap(),
            "node_modules"
        );
        assert_eq!(
            normalize_isolated_path("./node_modules/").unwrap(),
            "node_modules"
        );
        assert_eq!(
            normalize_isolated_path("apps/web/node_modules").unwrap(),
            "apps/web/node_modules"
        );
    }

    #[test]
    fn normalize_isolated_path_rejects_escapes_and_the_cwd_itself() {
        for path in ["", ".", "./", "/abs", "../up", "a/../b", "a//b"] {
            assert!(normalize_isolated_path(path).is_err(), "accepted {path:?}");
        }
    }

    #[test]
    fn isolated_path_volume_name_is_stable_and_distinct_per_repo_and_path() {
        let a = isolated_path_volume_name("/repo/a", "node_modules");
        assert_eq!(a, isolated_path_volume_name("/repo/a", "node_modules"));
        assert_ne!(a, isolated_path_volume_name("/repo/b", "node_modules"));
        assert_ne!(a, isolated_path_volume_name("/repo/a", ".venv"));
        assert!(a.starts_with(ISOLATED_PATH_VOLUME_PREFIX));
    }

    #[test]
    fn docker_run_command_mounts_isolated_paths_over_the_working_directory() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &["./node_modules/".to_owned()],
            &[],
        )
        .unwrap();
        let cwd = std::env::current_dir()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let isolated = format!(
            "{}:{cwd}/node_modules",
            isolated_path_volume_name(&cwd, "node_modules")
        );
        let isolated_at = args.iter().position(|arg| *arg == isolated).unwrap();
        let cwd_at = args
            .iter()
            .position(|arg| *arg == format!("{cwd}:{cwd}"))
            .unwrap();
        assert!(cwd_at < isolated_at);
    }

    #[cfg(windows)]
    #[test]
    fn docker_run_command_refuses_windows_extra_paths() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let error = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[super::super::extra_paths::ResolvedExtraPath {
                path: std::env::temp_dir(),
                read_only: false,
            }],
        )
        .unwrap_err();
        assert!(
            error.contains("refusing to mount workspace extra path"),
            "{error}"
        );
    }

    // Docker can't mount Windows paths (see `append_extra_path_mounts`).
    #[cfg(unix)]
    #[test]
    fn docker_run_command_mounts_workspace_extra_paths_at_their_host_paths() {
        let root = std::env::temp_dir().join(format!(
            "stashbase-docker-extra-paths-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let backend = root.join("backend");
        let docs = root.join("docs");
        std::fs::create_dir_all(backend.join(".git")).unwrap();
        std::fs::write(backend.join(".git/config"), "").unwrap();
        std::fs::write(backend.join(".git/config.worktree"), "").unwrap();
        std::fs::create_dir_all(backend.join("secrets")).unwrap();
        std::fs::create_dir_all(docs.join(".git")).unwrap();
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let extra_paths = [
            super::super::extra_paths::ResolvedExtraPath {
                path: backend.clone(),
                read_only: false,
            },
            super::super::extra_paths::ResolvedExtraPath {
                path: docs.clone(),
                read_only: true,
            },
        ];
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[backend.join("secrets").to_string_lossy().into_owned()],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &extra_paths,
        )
        .unwrap();
        let specs = mount_specs(&args);
        let b = backend.to_string_lossy();
        let d = docs.to_string_lossy();
        let backend_at = specs
            .iter()
            .position(|spec| *spec == format!("-v {b}:{b}"))
            .unwrap();
        let config_at = specs
            .iter()
            .position(|spec| *spec == format!("-v {b}/.git/config:{b}/.git/config:ro"))
            .unwrap();
        assert!(backend_at < config_at);
        assert!(specs.contains(&format!("-v {b}/.git/hooks:{b}/.git/hooks:ro")));
        assert!(specs.contains(&format!(
            "-v {b}/.git/config.worktree:{b}/.git/config.worktree:ro"
        )));
        assert!(backend.join(".git/hooks").is_dir(), "hooks dir pre-created");
        assert!(specs.contains(&format!("-v {d}:{d}:ro")));
        assert!(
            !specs
                .iter()
                .any(|spec| spec.starts_with(&format!("-v {d}/.git"))),
            "a read-only repo needs no git overlays: {specs:?}"
        );
        let secrets = backend.join("secrets").to_string_lossy().into_owned();
        let tmpfs_at = args.iter().position(|arg| *arg == secrets).unwrap();
        assert_eq!(args[tmpfs_at - 1], "--tmpfs");
        let _ = std::fs::remove_dir_all(&root);
    }

    // Docker can't mount Windows paths (see `append_extra_path_mounts`).
    #[cfg(unix)]
    #[test]
    fn docker_run_command_mounts_a_linked_worktree_extra_path_with_its_repository() {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "stashbase-docker-extra-worktree-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let main = root.join("main");
        let feature = root.join("feature");
        std::fs::create_dir_all(&main).unwrap();
        let git = |args: &[&str]| {
            let output = std::process::Command::new("git")
                .arg("-C")
                .arg(&main)
                .args(["-c", "user.email=t@t", "-c", "user.name=t"])
                .args(args)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        };
        git(&["init", "-q"]);
        git(&["commit", "-q", "--allow-empty", "-m", "init"]);
        git(&["worktree", "add", "-q", feature.to_str().unwrap()]);
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let mounts = linked_worktree_git_mounts(&feature).unwrap().unwrap();
        let common = main.join(".git");
        assert_eq!(mounts.common_dir, common);
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[super::super::extra_paths::ResolvedExtraPath {
                path: feature.clone(),
                read_only: false,
            }],
        )
        .unwrap();
        let specs = mount_specs(&args);
        let at = |spec: String| {
            specs
                .iter()
                .position(|candidate| *candidate == spec)
                .unwrap_or_else(|| panic!("missing {spec} in {specs:?}"))
        };
        let c = common.to_string_lossy();
        let admin = mounts.admin_dir.to_string_lossy();
        let f = feature.to_string_lossy();
        let common_at = at(format!("-v {c}:{c}"));
        let config_at = at(format!("-v {c}/config:{c}/config:ro"));
        let tmpfs_at = at(format!("--tmpfs {c}/worktrees"));
        let admin_at = at(format!("-v {admin}:{admin}"));
        assert!(common_at < config_at && config_at < tmpfs_at && tmpfs_at < admin_at);
        assert!(admin_at < at(format!("-v {f}/.git:{f}/.git:ro")));
        assert!(admin_at < at(format!("-v {admin}/commondir:{admin}/commondir:ro")));
        assert!(admin_at < at(format!("-v {admin}/gitdir:{admin}/gitdir:ro")));
        at(format!(
            "-v {admin}/config.worktree:{admin}/config.worktree:ro"
        ));
        at(format!("-v {c}/HEAD:{c}/HEAD:ro"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn linked_worktree_git_mounts_ignores_plain_repos_and_folders() {
        let root = std::env::temp_dir().join(format!(
            "stashbase-docker-extra-plain-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("repo/.git")).unwrap();
        std::fs::create_dir_all(root.join("folder")).unwrap();
        assert!(linked_worktree_git_mounts(&root.join("repo"))
            .unwrap()
            .is_none());
        assert!(linked_worktree_git_mounts(&root.join("folder"))
            .unwrap()
            .is_none());
        std::fs::write(root.join("folder/.git"), "nonsense\n").unwrap();
        assert!(linked_worktree_git_mounts(&root.join("folder")).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn docker_run_command_rejects_isolated_path_escaping_the_working_directory() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        assert!(docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &["../elsewhere".to_owned()],
            &[],
        )
        .is_err());
    }

    #[test]
    fn docker_shell_command_mounts_home_volume_and_runs_bash_in_image() {
        let args = docker_shell_command_args("my/image:tag", false, true);
        let joined = args.join(" ");
        assert!(joined.starts_with("run --rm -i -t "));
        assert!(joined.contains(&format!("-v {PERSISTENT_HOME_VOLUME}:{CONTAINER_HOME}")));
        assert!(joined.contains(&format!("-e HOME={CONTAINER_HOME}")));
        assert!(joined.contains("-e STASHBASE_SANDBOX=1"));
        assert!(joined.contains(&format!("-w {CONTAINER_HOME}")));
        assert!(joined.ends_with("--entrypoint bash my/image:tag"));
    }

    #[test]
    fn docker_shell_command_omits_pty_flag_when_stdin_is_not_a_terminal() {
        let args = docker_shell_command_args("img", false, false);
        assert!(!args.contains(&"-t".to_owned()));
    }

    #[test]
    fn docker_shell_command_uses_agent_run_user_unless_root() {
        let user_args = docker_run_user_flag_args();
        let args = docker_shell_command_args("img", false, false);
        assert!(user_args.iter().all(|arg| args.contains(arg)));

        let root_args = docker_shell_command_args("img", true, false);
        assert!(!root_args.contains(&"--user".to_owned()));
    }

    #[test]
    fn docker_run_command_drops_capabilities_and_denies_new_privileges() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        let cap_drop_index = args.iter().position(|arg| arg == "--cap-drop").unwrap();
        assert_eq!(args[cap_drop_index + 1], "ALL");
        // No --cap-add: the agent container never holds any added
        // capability. The network-layer firewall is set up by a separate
        // helper container (see start_netns_holder) whose namespace this
        // one joins via `--network container:<holder>`.
        assert!(!args.contains(&"--cap-add".to_owned()));
        assert!(args.contains(&"--security-opt".to_owned()));
        assert!(args.contains(&"no-new-privileges".to_owned()));
    }

    #[test]
    fn docker_run_command_always_adds_init_and_a_pids_limit() {
        // Unlike memory/cpus, these are never configurable per profile and
        // always applied — there's no legitimate workload either could
        // break, only a fork bomb or zombie-process leak they exist to
        // contain.
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        assert!(args.contains(&"--init".to_owned()));
        let pids_limit_index = args.iter().position(|arg| arg == "--pids-limit").unwrap();
        assert_eq!(args[pids_limit_index + 1], "2048");
    }

    #[test]
    fn docker_run_command_omits_resource_limits_by_default() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        assert!(!args.contains(&"--memory".to_owned()));
        assert!(!args.contains(&"--cpus".to_owned()));
    }

    #[test]
    fn docker_run_command_adds_memory_and_cpu_limits_when_configured() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            Some("2g"),
            Some("1.5"),
            &[],
            &[],
        )
        .unwrap();
        let memory_index = args.iter().position(|arg| arg == "--memory").unwrap();
        assert_eq!(args[memory_index + 1], "2g");
        let cpus_index = args.iter().position(|arg| arg == "--cpus").unwrap();
        assert_eq!(args[cpus_index + 1], "1.5");
    }

    #[test]
    fn docker_run_command_joins_the_netns_holders_network() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        let network_index = args.iter().position(|arg| arg == "--network").unwrap();
        assert_eq!(args[network_index + 1], "container:n-netns-holder");
    }

    #[test]
    fn docker_run_command_uses_user_flag_only_on_linux() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        // Restoring `--user` is safe here: the agent container never runs
        // any privileged setup itself, so it can start as the target
        // uid/gid immediately, unlike the earlier setpriv-based approach.
        if cfg!(target_os = "linux") {
            assert!(args.contains(&"--user".to_owned()));
        }
    }

    #[test]
    fn network_create_args_add_internal_flag_only_on_linux() {
        let args = network_create_args("n");
        if cfg!(target_os = "linux") {
            assert!(args.iter().any(|arg| arg == "--internal"));
        } else {
            assert!(!args.iter().any(|arg| arg == "--internal"));
        }
    }

    #[test]
    fn docker_run_command_skips_ca_bundle_mount_when_already_under_cwd() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let cwd = std::env::current_dir().unwrap();
        let ca_path = cwd.join("ca.pem").to_string_lossy().into_owned();
        let mut env_vars = std::collections::HashMap::new();
        env_vars.insert("SSL_CERT_FILE".to_owned(), ca_path);
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &std::env::current_dir().unwrap(),
            None,
            &[],
            &[],
            &env_vars,
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        // Only the cwd mount and the persistent home volume mount should
        // exist; no extra mount for a CA path that's already inside the
        // working directory.
        assert_eq!(args.iter().filter(|arg| *arg == "-v").count(), 2);
    }

    fn git_mount_fixture() -> (PathBuf, GitMounts) {
        let common = std::env::temp_dir()
            .join(format!(
                "stashbase-gitmounts-{}",
                uuid::Uuid::new_v4().simple()
            ))
            .join(".git");
        let admin = common.join("worktrees").join("amber-river-storm");
        std::fs::create_dir_all(&admin).unwrap();
        std::fs::create_dir_all(common.join("worktrees").join("someone-else")).unwrap();
        std::fs::write(common.join("config"), "").unwrap();
        std::fs::write(common.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(common.join("index"), "").unwrap();
        (
            common.clone(),
            GitMounts {
                common_dir: common,
                admin_dir: admin,
            },
        )
    }

    fn mount_specs(args: &[String]) -> Vec<String> {
        args.windows(2)
            .filter(|w| w[0] == "-v" || w[0] == "--tmpfs")
            .map(|w| format!("{} {}", w[0], w[1]))
            .collect()
    }

    #[test]
    fn git_mounts_whole_common_dir_rw_with_ro_overlays_after_it() {
        let (common, mounts) = git_mount_fixture();
        let c = common.to_string_lossy();
        let mut args = Vec::new();
        append_git_mounts(&mut args, &mounts).unwrap();
        let specs = mount_specs(&args);
        let pos = |needle: &str| {
            specs
                .iter()
                .position(|s| s == needle)
                .unwrap_or_else(|| panic!("missing {needle} in {specs:?}"))
        };
        let rw = pos(&format!("-v {c}:{c}"));
        // Overlays must come after the rw mount so they shadow it.
        for name in ["config", "hooks", "HEAD", "index"] {
            let p = common.join(name).to_string_lossy().into_owned();
            assert!(pos(&format!("-v {p}:{p}:ro")) > rw, "{name}");
        }
    }

    #[test]
    fn git_mounts_precreate_hooks_dir() {
        let (common, mounts) = git_mount_fixture();
        assert!(!common.join("hooks").exists());
        append_git_mounts(&mut Vec::new(), &mounts).unwrap();
        assert!(common.join("hooks").is_dir());
    }

    #[test]
    fn git_mounts_hide_other_worktrees() {
        let (common, mounts) = git_mount_fixture();
        let a = mounts.admin_dir.to_string_lossy();
        let mut args = Vec::new();
        append_git_mounts(&mut args, &mounts).unwrap();
        let specs = mount_specs(&args);
        let tmpfs = specs
            .iter()
            .position(|s| *s == format!("--tmpfs {}", common.join("worktrees").display()))
            .expect("worktrees hidden");
        let own = specs
            .iter()
            .position(|s| *s == format!("-v {a}:{a}"))
            .expect("own admin dir mounted");
        assert!(
            own > tmpfs,
            "own admin dir must be mounted on top of the tmpfs"
        );
        let config = specs
            .iter()
            .position(|s| {
                let config = mounts.admin_dir.join("config.worktree");
                *s == format!("-v {0}:{0}:ro", config.display())
            })
            .expect("own worktree config mounted read-only");
        assert!(
            config > own,
            "read-only overlay must come after the admin dir mount"
        );
        assert!(mounts.admin_dir.join("config.worktree").is_file());
    }

    #[test]
    fn git_mounts_protect_submodule_configs_when_present() {
        let (common, mounts) = git_mount_fixture();
        std::fs::create_dir_all(common.join("modules")).unwrap();
        let mut args = Vec::new();
        append_git_mounts(&mut args, &mounts).unwrap();
        let modules = common.join("modules").to_string_lossy().into_owned();
        assert!(mount_specs(&args).contains(&format!("-v {modules}:{modules}:ro")));
    }

    #[test]
    fn docker_run_command_uses_the_given_workdir_and_git_mounts() {
        let network = DockerRunNetwork {
            name: "n".to_owned(),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let (common, mounts) = git_mount_fixture();
        let workdir = std::env::temp_dir().join("stashbase-some-worktree");
        let (_, args) = docker_run_command(
            "claude",
            &network,
            &workdir,
            Some(&mounts),
            &[],
            &[],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[],
        )
        .unwrap();
        let w = workdir.to_string_lossy().into_owned();
        let c = common.to_string_lossy().into_owned();
        assert!(args.windows(2).any(|p| p[0] == "-w" && p[1] == w));
        assert!(args
            .windows(2)
            .any(|p| p[0] == "-v" && p[1] == format!("{w}:{w}")));
        assert!(args
            .windows(2)
            .any(|p| p[0] == "-v" && p[1] == format!("{c}:{c}")));
    }

    #[test]
    fn remove_isolated_path_volumes_under_removes_the_worktrees_volumes() {
        let _guard = docker_daemon_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if docker_enforcement_error().is_some() {
            eprintln!("skipping: Docker not available in this environment");
            return;
        }
        let worktree = format!("/stashbase-test-worktree-{}", uuid::Uuid::new_v4().simple());
        let workdir = format!("{worktree}/sub");
        let other = format!("{worktree}-other");
        let create = |cwd: &str, path: &str| {
            let name = isolated_path_volume_name(cwd, path);
            let output = std::process::Command::new("docker")
                .args([
                    "volume",
                    "create",
                    "--label",
                    &format!("{ISOLATED_PATH_LABEL}={path}"),
                    "--label",
                    &format!("{ISOLATED_PATH_REPO_LABEL}={cwd}"),
                    &name,
                ])
                .output()
                .unwrap();
            assert!(output.status.success());
            name
        };
        let inside = create(&workdir, "node_modules");
        let unrelated = create(&other, "node_modules");

        let errors = remove_isolated_path_volumes_under(Path::new(&worktree));

        assert!(errors.is_empty(), "{errors:?}");
        let exists = |name: &str| {
            std::process::Command::new("docker")
                .args(["volume", "inspect", name])
                .output()
                .is_ok_and(|output| output.status.success())
        };
        assert!(!exists(&inside), "the worktree's volume is removed");
        assert!(exists(&unrelated), "a sibling path's volume is kept");
        let _ = remove_volume(&unrelated);
    }

    /// End to end against a real container: the agent can't move a protected
    /// path away by renaming a folder above it, can't reach a hidden one
    /// through the pins, and can still move everything else around.
    #[test]
    #[cfg(unix)]
    fn folders_above_protected_paths_stay_in_place_in_a_container() {
        let _guard = docker_daemon_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if docker_enforcement_error().is_some() {
            eprintln!("skipping: Docker not available in this environment");
            return;
        }
        ensure_default_sandbox_image_for_tests();

        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("stashbase-pinned-{}", uuid::Uuid::new_v4()));
        let (repo, extra) = (root.join("repo"), root.join("extra"));
        for folder in ["a/b/secret", ".stashbase/agents", "plain", "other"] {
            std::fs::create_dir_all(repo.join(folder)).unwrap();
        }
        std::fs::create_dir_all(extra.join(".git/hooks")).unwrap();
        std::fs::write(repo.join("a/b/secret/key"), "TOPSECRET").unwrap();
        std::fs::write(repo.join("file"), "file").unwrap();
        let path = |name: &str| repo.join(name).to_string_lossy().into_owned();

        let network = DockerRunNetwork {
            name: format!("stashbase-pins-test-{}", uuid::Uuid::new_v4().simple()),
            gateway_ip: "172.30.0.1".to_owned(),
        };
        let script = format!(
            "test -e a/b/secret/key && exit 10; \
             test -d /run/stashbase-pins/0 || exit 11; \
             grep -rqs TOPSECRET /run/stashbase-pins && exit 12; \
             mv a moved 2>/dev/null && exit 13; \
             mv a/b moved 2>/dev/null && exit 14; \
             mv .stashbase moved 2>/dev/null && exit 15; \
             mv '{git}' '{git}.old' 2>/dev/null && exit 16; \
             node -e \"const fs = require('fs'); fs.renameSync('file', 'a/b/file'); \
             fs.linkSync('a/b/file', 'linked'); fs.renameSync('plain', 'other/plain')\" || exit 17; \
             exit 0",
            git = extra.join(".git").display()
        );
        let (program, mut args) = docker_run_command(
            "sh",
            &network,
            &repo,
            None,
            &[path("a/b/secret")],
            &[path(".stashbase/agents")],
            &std::collections::HashMap::new(),
            false,
            DEFAULT_SANDBOX_IMAGE,
            None,
            None,
            &[],
            &[super::super::extra_paths::ResolvedExtraPath {
                path: extra.clone(),
                read_only: false,
            }],
        )
        .unwrap();
        // The mounts are what's tested: no network, so no firewall container.
        let namespace = format!("container:{}", netns_holder_name(&network));
        let at = args.iter().position(|arg| *arg == namespace).unwrap();
        args[at] = "none".to_owned();
        args.extend(["-c".to_owned(), script]);
        let output = std::process::Command::new(program)
            .args(&args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "container script failed with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(repo.join("a/b/secret/key").is_file());
        assert!(repo.join("other/plain").is_dir() && repo.join("linked").is_file());
        std::fs::remove_dir_all(root).unwrap();
    }

    /// End to end against a real container, with the layout a `--worktree`
    /// run uses: git works in the worktree, protected files stay read-only,
    /// the user's checkout isn't visible at all, and the host-side restore
    /// undoes what the agent did. Skips without Docker or without the
    /// default image already built (it never builds or pulls one).
    #[test]
    fn worktree_git_works_in_a_container_and_host_restores_afterwards() {
        use crate::handlers::run::worktree::{create_run_worktree, test_support};

        let _guard = docker_daemon_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if docker_enforcement_error().is_some() {
            eprintln!("skipping: Docker not available in this environment");
            return;
        }
        let image_present = std::process::Command::new("docker")
            .args(["image", "inspect", DEFAULT_SANDBOX_IMAGE])
            .output()
            .is_ok_and(|output| output.status.success());
        if !image_present {
            eprintln!("skipping: {DEFAULT_SANDBOX_IMAGE} is not built");
            return;
        }

        let (repo, _) = test_support::fixture();
        let wt = create_run_worktree(&repo, "amber-river-storm", None).unwrap();
        let other_before = test_support::git(&repo, &["rev-parse", "other"]);
        let w = wt.path.to_string_lossy().into_owned();
        let mut args = vec![
            "run".to_owned(),
            "--rm".to_owned(),
            "--entrypoint".to_owned(),
            "sh".to_owned(),
            "-v".to_owned(),
            format!("{w}:{w}"),
            "-w".to_owned(),
            w.clone(),
        ];
        args.extend(docker_run_user_flag_args());
        append_git_mounts(&mut args, &GitMounts::from(&wt)).unwrap();
        let config = wt.common_dir.join("config").to_string_lossy().into_owned();
        let hooks = wt.common_dir.join("hooks").to_string_lossy().into_owned();
        let admin = wt.admin_dir.to_string_lossy().into_owned();
        let checkout_file = repo.join("sub/f").to_string_lossy().into_owned();
        let script = format!(
            "export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t HOME=/tmp; \
             git config --global --add safe.directory '*' && \
             echo agent > agent.txt && git add agent.txt && git commit -qm agent || exit 10; \
             test -e '{checkout_file}' && exit 11; \
             echo evil >> '{config}' && exit 12; \
             mv '{hooks}' '{hooks}.bak' && exit 13; \
             git update-ref refs/heads/other $(git commit-tree HEAD^{{tree}} -m evil) || exit 14; \
             printf '[core]\\n\\tfsmonitor = true\\n' > '{admin}/config.worktree' 2>/dev/null && exit 15; \
             echo 'gitdir: /evil' > .git || exit 16; \
             exit 0"
        );
        args.extend([DEFAULT_SANDBOX_IMAGE.to_owned(), "-c".to_owned(), script]);
        let output = std::process::Command::new("docker")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "container script failed with {:?}: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );

        assert!(wt.restore_pointers().unwrap(), "tampering must be detected");
        assert_eq!(
            std::fs::read_to_string(wt.admin_dir.join("config.worktree")).unwrap(),
            "",
            "the agent couldn't write its worktree config"
        );
        assert!(wt.common_dir.join("hooks").is_dir());
        let changes = wt.restore_foreign_refs().unwrap();
        assert!(changes
            .iter()
            .any(|change| change.contains("refs/heads/other")));
        assert_eq!(
            test_support::git(&repo, &["rev-parse", "other"]),
            other_before
        );
        assert_eq!(
            test_support::git(
                &repo,
                &["log", "-1", "--format=%s", "stashbase/amber-river-storm"]
            ),
            "agent"
        );
    }
}
