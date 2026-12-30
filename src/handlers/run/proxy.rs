//! Embedded, per-command credential proxy for `stashbase run --proxy` and
//! `stashbase agent run`.
//!
//! The proxy binds only to localhost and lives for the child process lifetime.
//! HTTPS traffic is intercepted with a temporary locally-trusted CA so it can
//! replace Stashbase placeholders in approved request headers before forwarding
//! them to policy-approved destinations. It also enforces ordinary egress rules
//! and records metadata-only audit events for agent sessions.
//!
//! This is experimental local exposure reduction, not a hardened general-purpose
//! proxy or isolation boundary.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    convert::Infallible,
    fs::{self, OpenOptions},
    future::Future,
    io::Write,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use futures_util::{Stream, StreamExt};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, StreamBody};
use hyper::{
    body::{Bytes, Frame, Incoming},
    client::conn::http1 as client_http1,
    header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE},
    server::conn::http1,
    service::service_fn,
    Method, Request, Response, StatusCode,
};
use hyper_util::rt::TokioIo;
use log::debug;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls::{
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    ClientConfig, ServerConfig,
};
use rustls_platform_verifier::BuilderVerifierExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use short_uuid::ShortUuid;
use tokio::{
    io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinHandle,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

use crate::{
    handlers::agent::policy::{
        authorize_secret_request, could_allow_with_body, first_unlisted_field,
        first_unmet_condition, host_matches, normalize_host, normalize_secret_http_policy,
        parse_json_with_unique_keys, percent_decode, read_request_body, secret_policy_needs_body,
        RequestBody, SecretAuthorization, SecretAuthorizationDecision, SecretHttpPolicy,
    },
    models::agent::{AgentHttpRuleEffect, AgentMcpRule, SandboxBackend},
    REQUEST_TIMEOUT_SECS,
};

use super::address_guard::{AddressDenied, AddressGuard};
use super::routing::{RemoteMode, RemoteRouting};
#[cfg(test)]
use crate::models::agent::AgentHttpRule;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;
type ProxyFuture = Pin<Box<dyn Future<Output = Result<Response<ProxyBody>, Infallible>> + Send>>;

const AUDIT_LOG_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const AUDIT_LOG_MAX_FILES: usize = 1_000;
const MCP_INSPECTION_HEADER: &str = "x-stashbase-mcp-inspection";
const DEPENDENCY_HOOK_PATH: &str = "/__stashbase/dependency-check";
const SECRET_SCAN_HOOK_PATH: &str = "/__stashbase/scan";
/// Where a sandboxed git hook asks the proxy to run `stashbase scan` on the host.
pub const SCAN_BROKER_URL_ENV: &str = "STASHBASE_SCAN_BROKER_URL";
const SECRET_SCAN_BODY_LIMIT: usize = 1024 * 1024;
const AGENT_HOOK_PATH: &str = "/__stashbase/agent-hook";
/// Where the `stashbase` stand-in in the Docker sandbox sends agent hook
/// payloads, so `stashbase agent hooks` runs on the host.
pub const AGENT_HOOK_URL_ENV: &str = "STASHBASE_AGENT_HOOK_URL";
const AGENT_HOOK_BODY_LIMIT: usize = 1024 * 1024;

/// Authenticated hooks the proxy serves on the parent's behalf, so the child
/// never holds the Stashbase API key.
pub struct HookBrokerConfig {
    pub api_key: String,
    pub dependency_check: bool,
    /// Enables the secret-scan route.
    pub secret_scan: Option<SecretScanConfig>,
    /// Enables the route that runs `stashbase agent hooks` on the host, for
    /// a sandbox without the CLI. Only served with `dependency_check`.
    pub agent_hook: Option<SecretScanConfig>,
}

pub struct SecretScanConfig {
    /// The run's working directory, scanned on the host.
    pub workdir: PathBuf,
    pub timeout: Duration,
    pub isolation: ScanIsolation,
}

pub enum ScanIsolation {
    /// The scan reads an agent-controlled repository, so it runs with roughly
    /// the agent's own view of the host filesystem.
    Confined(super::scan_sandbox::ScanConfinement),
    /// Runs `exe` directly, for tests of the route itself.
    #[cfg(test)]
    Unconfined { exe: PathBuf },
}

/// An empty home for one scan, so it reads none of the user's dotfiles
/// (git's global config, the CLI's own config) and can still write.
struct ScratchHome(PathBuf);

impl ScratchHome {
    fn create() -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("stashbase-scan-home-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for ScratchHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct HookBroker {
    token: String,
    client: reqwest::Client,
    api_key: String,
    dependency_check: bool,
    secret_scan: Option<SecretScanConfig>,
    agent_hook: Option<SecretScanConfig>,
    // One scan at a time: concurrent hooks would race on the same index.
    scan_lock: tokio::sync::Mutex<()>,
}

impl HookBroker {
    fn authorized(&self, request: &Request<Incoming>) -> bool {
        request.method() == Method::POST
            && request.uri().query().is_none()
            && request
                .headers()
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value == format!("Bearer {}", self.token))
    }
}

/// One metadata-only event emitted by the local proxy audit log.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Hash)]
pub struct ProxyAuditLogEvent {
    pub timestamp: String,
    pub session_id: String,
    pub profile: String,
    /// SHA-256 fingerprint of the normalized policy snapshot for this run.
    pub policy_fingerprint: String,
    /// Opaque local audit-event ID.
    pub event_id: String,
    /// Present only on `session_started`; identifies the selected profile file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_source: Option<String>,
    /// RFC 3339 modification time of the selected profile file at startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_file_modified_at: Option<String>,
    /// SHA-256 of the selected profile file at startup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_file_sha256: Option<String>,
    /// Present only on `session_started` when `[config_env]` sets variables:
    /// their names, never their values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_env_names: Option<Vec<String>>,
    pub action: String,
    /// Present only on `session_started` for remote sessions: `credential` or `full`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_mode: Option<String>,
    /// How a remote session carried this destination: `remote` or `direct`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    pub destination_host: Option<String>,
    /// Filesystem path for filesystem-policy events; request path (no query)
    /// for MCP and credential-denial events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// MCP tool name for MCP tool-call audit events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_tool: Option<String>,
    /// Filesystem operation denied by policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    pub method: Option<String>,
    #[serde(default)]
    pub binding_name: Option<String>,
    /// Binding origin, such as `secret` or `personal_credential`. This is
    /// metadata only; audit logs never contain binding values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_source: Option<String>,
    pub response_status: Option<u16>,
    pub duration_ms: Option<u64>,
    /// Bytes actually relayed from the child to the destination.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_bytes: Option<u64>,
    /// Bytes actually relayed from the destination to the child.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<u64>,
    /// Short code for why the proxy refused an MCP request, such as
    /// `allow_condition_failed:arguments.team`. Names profile field paths only,
    /// never request values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Filters for the local audit-log viewer: exact matches, except that a bare
/// `reason` code also matches its field-specific variants.
#[derive(Debug, Clone, Default)]
pub struct ProxyAuditLogFilter {
    pub profile: Option<String>,
    pub action: Option<String>,
    pub reason: Option<String>,
    pub host: Option<String>,
    pub session: Option<String>,
    pub id: Option<String>,
}

impl ProxyAuditLogFilter {
    fn matches(&self, event: &ProxyAuditLogEvent) -> bool {
        self.profile
            .as_ref()
            .is_none_or(|value| value == &event.profile)
            && self
                .action
                .as_ref()
                .is_none_or(|value| value == &event.action)
            && self.reason.as_ref().is_none_or(|value| {
                event
                    .reason
                    .as_ref()
                    .is_some_and(|reason| reason_matches(value, reason))
            })
            && self.host.as_ref().is_none_or(|value| {
                event
                    .destination_host
                    .as_ref()
                    .is_some_and(|host| host == value)
            })
            && self
                .session
                .as_ref()
                .is_none_or(|value| value == &event.session_id)
            && self
                .id
                .as_ref()
                .is_none_or(|value| value == &event.event_id)
    }
}

/// `allow_condition_failed` matches `allow_condition_failed:arguments.team`
/// as well as itself; a full reason matches only exactly.
fn reason_matches(filter: &str, reason: &str) -> bool {
    reason == filter
        || reason
            .strip_prefix(filter)
            .is_some_and(|rest| rest.starts_with(':'))
}

/// Private, metadata-only audit log for one proxy session.
#[derive(Debug, Clone)]
pub struct ProxyAuditLog {
    session_id: String,
    profile: String,
    policy_fingerprint: String,
    profile_provenance: Option<ProfileAuditProvenance>,
    /// `[config_env]` variable names (never values), recorded on `session_started`.
    config_env_names: Arc<Vec<String>>,
    binding_sources: Arc<HashMap<String, String>>,
    routing: Option<Arc<RwLock<RemoteRouting>>>,
    path: Arc<PathBuf>,
    file: Arc<Mutex<std::fs::File>>,
}

/// Immutable provenance for the profile file selected when an agent session starts.
#[derive(Debug, Clone)]
pub struct ProfileAuditProvenance {
    source: String,
    modified_at: String,
    sha256: String,
}

impl ProfileAuditProvenance {
    pub fn from_file(source: String, path: &Path) -> Result<Self> {
        let metadata = fs::metadata(path).with_context(|| {
            format!(
                "Could not read agent profile metadata from '{}'.",
                path.display()
            )
        })?;
        let modified_at = DateTime::<Utc>::from(metadata.modified().with_context(|| {
            format!(
                "Could not read agent profile modification time from '{}'.",
                path.display()
            )
        })?)
        .to_rfc3339();
        let sha256 = hex::encode(Sha256::digest(fs::read(path).with_context(|| {
            format!("Could not read agent profile file '{}'.", path.display())
        })?));
        Ok(Self {
            source,
            modified_at,
            sha256,
        })
    }
}

impl ProxyAuditLog {
    /// Uses the control-plane session identifier so local metadata can be
    /// correlated with future server-side remote-proxy audit events.
    pub fn local_with_session_id(
        profile: &str,
        session_id: String,
        policy_fingerprint: String,
    ) -> Result<Self> {
        let directory = local_proxy_audit_directory()?;
        fs::create_dir_all(&directory)?;
        #[cfg(unix)]
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        prune_proxy_audit_logs(&directory)?;

        let path = directory.join(format!("agent-{}.jsonl", session_id));
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)?;
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;

        Ok(Self {
            session_id,
            profile: profile.to_owned(),
            policy_fingerprint,
            profile_provenance: None,
            config_env_names: Arc::new(Vec::new()),
            binding_sources: Arc::new(HashMap::new()),
            routing: None,
            path: Arc::new(path),
            file: Arc::new(Mutex::new(file)),
        })
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn policy_fingerprint(&self) -> &str {
        &self.policy_fingerprint
    }

    pub fn record_filesystem_denied(&self, path: &str, operation: &str) -> String {
        let id = new_local_audit_event_id();
        self.record_with_bytes(
            "filesystem_denied",
            Some(path),
            None,
            None,
            Some(StatusCode::FORBIDDEN),
            None,
            Some(&id),
            None,
            None,
            Some(path),
            Some(operation),
            None,
            None,
        );
        id
    }

    pub fn with_profile_provenance(mut self, profile_provenance: ProfileAuditProvenance) -> Self {
        self.profile_provenance = Some(profile_provenance);
        self
    }

    /// Records the session's `[config_env]` variable names on
    /// `session_started`, so runs that differ only in env can be told apart.
    /// Names only: values may be configuration the user considers private.
    pub fn with_config_env_names(mut self, names: Vec<String>) -> Self {
        self.config_env_names = Arc::new(names);
        self
    }

    /// Adds non-sensitive binding origin metadata for remote audit events.
    pub fn with_binding_sources(mut self, binding_sources: HashMap<String, String>) -> Self {
        self.binding_sources = Arc::new(binding_sources);
        self
    }

    /// Records the routing of a remote session: its mode on `session_started`
    /// and, for each event with a destination, whether it went remote or direct.
    pub fn with_routing(mut self, routing: Arc<RwLock<RemoteRouting>>) -> Self {
        self.routing = Some(routing);
        self
    }

    fn record(
        &self,
        action: &str,
        host: Option<&str>,
        method: Option<&Method>,
        secret_name: Option<&str>,
        status: Option<StatusCode>,
        duration: Option<Duration>,
        id: Option<&str>,
    ) {
        self.record_with_bytes(
            action,
            host,
            method,
            secret_name,
            status,
            duration,
            id,
            None,
            None,
            None,
            None,
            None,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_with_bytes(
        &self,
        action: &str,
        host: Option<&str>,
        method: Option<&Method>,
        secret_name: Option<&str>,
        status: Option<StatusCode>,
        duration: Option<Duration>,
        id: Option<&str>,
        request_bytes: Option<u64>,
        response_bytes: Option<u64>,
        path: Option<&str>,
        operation: Option<&str>,
        mcp_tool: Option<&str>,
        reason: Option<&str>,
    ) {
        // Every audit event, including streamed request outcomes, passes
        // through here. Only the action kind is counted, never its details.
        crate::telemetry::count_action(action);
        let event = ProxyAuditLogEvent {
            timestamp: Utc::now().to_rfc3339(),
            session_id: self.session_id.clone(),
            profile: self.profile.clone(),
            policy_fingerprint: self.policy_fingerprint.clone(),
            event_id: id
                .map(str::to_owned)
                .unwrap_or_else(new_local_audit_event_id),
            profile_source: (action == "session_started")
                .then(|| {
                    self.profile_provenance
                        .as_ref()
                        .map(|provenance| provenance.source.clone())
                })
                .flatten(),
            profile_file_modified_at: (action == "session_started")
                .then(|| {
                    self.profile_provenance
                        .as_ref()
                        .map(|provenance| provenance.modified_at.clone())
                })
                .flatten(),
            profile_file_sha256: (action == "session_started")
                .then(|| {
                    self.profile_provenance
                        .as_ref()
                        .map(|provenance| provenance.sha256.clone())
                })
                .flatten(),
            config_env_names: (action == "session_started" && !self.config_env_names.is_empty())
                .then(|| self.config_env_names.to_vec()),
            action: action.to_owned(),
            routing_mode: (action == "session_started")
                .then(|| {
                    self.routing
                        .as_ref()
                        .and_then(|routing| routing.read().ok())
                        .map(|routing| routing.mode.as_str().to_owned())
                })
                .flatten(),
            route: (action != "filesystem_denied")
                .then(|| {
                    let host = host?;
                    let routing = self.routing.as_ref()?.read().ok()?;
                    Some(
                        if routing.is_remote(host) {
                            "remote"
                        } else {
                            "direct"
                        }
                        .to_owned(),
                    )
                })
                .flatten(),
            destination_host: (action != "filesystem_denied")
                .then(|| host)
                .flatten()
                .map(str::to_owned),
            path: path.map(str::to_owned),
            operation: operation.map(str::to_owned),
            mcp_tool: mcp_tool.map(str::to_owned),
            method: method.map(Method::as_str).map(str::to_owned),
            binding_name: secret_name.map(str::to_owned),
            binding_source: secret_name
                .and_then(|name| self.binding_sources.get(name))
                .cloned(),
            response_status: status.map(|status| status.as_u16()),
            duration_ms: duration.and_then(|duration| u64::try_from(duration.as_millis()).ok()),
            request_bytes,
            response_bytes,
            reason: reason.map(str::to_owned),
        };
        if let Ok(mut file) = self.file.lock() {
            let _ = writeln!(
                file,
                "{}",
                serde_json::to_string(&event).unwrap_or_default()
            );
        }
    }
}

const RESPONSE_NOT_INSPECTABLE: &str = "The response to a request carrying a credential used a content encoding the Agent Proxy can't inspect";

/// Where a redaction in a response is recorded.
struct RedactionAudit {
    audit_log: Option<ProxyAuditLog>,
    host: Option<String>,
    method: Method,
    secret_name: Option<String>,
    status: StatusCode,
    request_id: String,
}

impl RedactionAudit {
    fn record(&self) {
        if let Some(audit_log) = &self.audit_log {
            audit_log.record(
                "credential_redacted",
                self.host.as_deref(),
                Some(&self.method),
                self.secret_name.as_deref(),
                Some(self.status),
                None,
                Some(&self.request_id),
            );
        }
    }
}

type ResponseStream<E = reqwest::Error> = Pin<Box<dyn Stream<Item = Result<Bytes, E>> + Send>>;

/// Replaces real credential values in header values. Returns whether any was.
fn redact_headers(redactor: &super::redact::Redactor, headers: &mut HeaderMap) -> bool {
    let mut redacted = false;
    for value in headers.values_mut() {
        if let Some(clean) = redactor.redact(value.as_bytes()) {
            if let Ok(clean) = HeaderValue::from_bytes(&clean) {
                *value = clean;
                redacted = true;
            }
        }
    }
    redacted
}

/// Whether a response body is encoded, so that a credential in it can't be seen.
fn body_is_encoded(headers: &HeaderMap) -> bool {
    headers
        .get(hyper::header::CONTENT_ENCODING)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| !value.trim().eq_ignore_ascii_case("identity"))
}

/// `inner` with real credential values replaced by their placeholders. The
/// redaction is recorded once, when the body ends.
fn redact_stream<E: Send + 'static>(
    inner: impl Stream<Item = Result<Bytes, E>> + Send + 'static,
    redactor: Option<Arc<super::redact::Redactor>>,
    audit: RedactionAudit,
) -> ResponseStream<E> {
    let Some(redactor) = redactor else {
        return Box::pin(inner);
    };
    let state = (
        Box::pin(inner) as ResponseStream<E>,
        super::redact::StreamRedactor::new(redactor),
        audit,
        false,
    );
    Box::pin(futures_util::stream::unfold(
        state,
        |(mut inner, mut redactor, audit, done)| async move {
            if done {
                return None;
            }
            loop {
                match inner.next().await {
                    Some(Ok(chunk)) => {
                        let output = redactor.push(&chunk);
                        if !output.is_empty() {
                            return Some((Ok(output), (inner, redactor, audit, false)));
                        }
                    }
                    Some(Err(error)) => {
                        return Some((Err(error), (inner, redactor, audit, true)));
                    }
                    None => {
                        let tail = redactor.finish();
                        if redactor.matched {
                            audit.record();
                        }
                        if tail.is_empty() {
                            return None;
                        }
                        return Some((Ok(tail), (inner, redactor, audit, true)));
                    }
                }
            }
        },
    ))
}

/// Counts response data as Hyper relays it to the child, then records the final
/// audit event on normal completion or early stream drop.
struct AuditedResponseStream {
    inner: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    request_bytes: Arc<AtomicU64>,
    response_bytes: u64,
    audit_log: Option<ProxyAuditLog>,
    request_id: String,
    action: &'static str,
    host: Option<String>,
    path: Option<String>,
    method: Method,
    secret_name: Option<String>,
    mcp_tool: Option<String>,
    status: StatusCode,
    started: Instant,
    recorded: bool,
}

impl AuditedResponseStream {
    #[allow(clippy::too_many_arguments)]
    fn new(
        inner: impl Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
        request_bytes: Arc<AtomicU64>,
        audit_log: Option<ProxyAuditLog>,
        request_id: String,
        action: &'static str,
        host: Option<String>,
        path: Option<String>,
        method: Method,
        secret_name: Option<String>,
        mcp_tool: Option<String>,
        status: StatusCode,
        started: Instant,
    ) -> Self {
        Self {
            inner: Box::pin(inner),
            request_bytes,
            response_bytes: 0,
            audit_log,
            request_id,
            action,
            host,
            path,
            method,
            secret_name,
            mcp_tool,
            status,
            started,
            recorded: false,
        }
    }

    fn record_once(&mut self) {
        if self.recorded {
            return;
        }
        self.recorded = true;
        if let Some(audit_log) = &self.audit_log {
            audit_log.record_with_bytes(
                self.action,
                self.host.as_deref(),
                Some(&self.method),
                self.secret_name.as_deref(),
                Some(self.status),
                Some(self.started.elapsed()),
                Some(&self.request_id),
                Some(self.request_bytes.load(Ordering::Relaxed)),
                Some(self.response_bytes),
                self.path.as_deref(),
                None,
                self.mcp_tool.as_deref(),
                None,
            );
        }
    }
}

impl Stream for AuditedResponseStream {
    type Item = Result<Frame<Bytes>, BoxError>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(context) {
            Poll::Ready(Some(Ok(chunk))) => {
                self.response_bytes = self.response_bytes.saturating_add(chunk.len() as u64);
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Some(Err(Box::new(error)))),
            Poll::Ready(None) => {
                self.record_once();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for AuditedResponseStream {
    fn drop(&mut self) {
        self.record_once();
    }
}

/// Filters complete SSE lines while retaining only an incomplete trailing line.
/// This keeps long-lived MCP responses incremental instead of waiting for EOF.
struct McpToolsListSseStream {
    inner: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>>,
    pending: Vec<u8>,
    policy: ProxyPolicy,
    host: Option<String>,
    path: String,
    finished: bool,
}

impl McpToolsListSseStream {
    fn new(
        inner: impl Stream<Item = Result<Bytes, reqwest::Error>> + Send + 'static,
        policy: ProxyPolicy,
        host: Option<String>,
        path: String,
    ) -> Self {
        Self {
            inner: Box::pin(inner),
            pending: Vec::new(),
            policy,
            host,
            path,
            finished: false,
        }
    }

    fn filter_bytes(&self, bytes: &[u8]) -> Bytes {
        filter_mcp_tools_list_sse_response(bytes, &self.policy, self.host.as_deref(), &self.path)
            .expect("serializing an MCP JSON value cannot fail")
    }
}

impl Stream for McpToolsListSseStream {
    type Item = Result<Bytes, reqwest::Error>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<Option<Self::Item>> {
        loop {
            match self.inner.as_mut().poll_next(context) {
                Poll::Ready(Some(Ok(chunk))) => {
                    self.pending.extend_from_slice(&chunk);
                    let Some(end) = self.pending.iter().rposition(|byte| *byte == b'\n') else {
                        continue;
                    };
                    let complete = self.pending.drain(..=end).collect::<Vec<_>>();
                    return Poll::Ready(Some(Ok(self.filter_bytes(&complete))));
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(error))),
                Poll::Ready(None) if !self.finished => {
                    self.finished = true;
                    if self.pending.is_empty() {
                        return Poll::Ready(None);
                    }
                    let trailing = std::mem::take(&mut self.pending);
                    return Poll::Ready(Some(Ok(self.filter_bytes(&trailing))));
                }
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Returns the most recent local audit events, ordered oldest to newest.
pub fn read_local_proxy_audit_logs(
    limit: usize,
    since: Option<Duration>,
    filter: &ProxyAuditLogFilter,
) -> Result<Vec<ProxyAuditLogEvent>> {
    let directory = local_proxy_audit_directory()?;
    if !directory.exists() {
        return Ok(Vec::new());
    }

    let cutoff = since
        .and_then(|duration| chrono::Duration::from_std(duration).ok())
        .map(|duration| Utc::now() - duration);
    let mut events = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !name.starts_with("agent-") || !name.ends_with(".jsonl") || !entry.file_type()?.is_file()
        {
            continue;
        }

        let contents = fs::read_to_string(entry.path())?;
        for line in contents.lines() {
            let Ok(event) = serde_json::from_str::<ProxyAuditLogEvent>(line) else {
                continue;
            };
            let timestamp = DateTime::parse_from_rfc3339(&event.timestamp)
                .ok()
                .map(|timestamp| timestamp.with_timezone(&Utc));
            if cutoff.is_some_and(|cutoff| timestamp.is_some_and(|timestamp| timestamp < cutoff)) {
                continue;
            }
            if filter.matches(&event) {
                events.push(event);
            }
        }
    }

    events.sort_by(|left, right| left.timestamp.cmp(&right.timestamp));
    if events.len() > limit {
        events.drain(..events.len() - limit);
    }
    Ok(events)
}

fn local_proxy_audit_directory() -> Result<PathBuf> {
    let config_path = crate::config::config::get_config_path()?;
    Ok(config_path
        .parent()
        .context("Stashbase config path has no parent directory")?
        .join("audit"))
}

/// Keeps local audit storage bounded without touching files outside our session naming scheme.
fn prune_proxy_audit_logs(directory: &Path) -> Result<()> {
    let now = SystemTime::now();
    let mut logs = Vec::new();

    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let file_name = file_name.to_string_lossy();
        if !file_name.starts_with("agent-") || !file_name.ends_with(".jsonl") {
            continue;
        }
        if !entry.file_type()?.is_file() {
            continue;
        }

        let modified = entry.metadata()?.modified()?;
        if now
            .duration_since(modified)
            .is_ok_and(|age| age > AUDIT_LOG_RETENTION)
        {
            fs::remove_file(entry.path())?;
        } else {
            logs.push((entry.path(), modified));
        }
    }

    // Reserve a slot for the session log that is about to be created.
    logs.sort_by_key(|(_, modified)| *modified);
    let excess = logs.len().saturating_sub(AUDIT_LOG_MAX_FILES - 1);
    for (path, _) in logs.into_iter().take(excess) {
        fs::remove_file(path)?;
    }

    Ok(())
}

/// Destination policy for credentials proxied into an agent process.
#[derive(Debug, Clone)]
pub struct ProxyPolicy {
    pub secret_policies: HashMap<String, SecretHttpPolicy>,
    pub secret_injections: HashMap<String, SecretInjection>,
    pub allowed_egress_hosts: HashSet<String>,
    pub denied_hosts: HashSet<String>,
    pub denied_read_paths: Vec<String>,
    pub denied_write_paths: Vec<String>,
    pub allow_network_listeners: bool,
    /// Whether credential-bearing requests must also satisfy egress policy.
    pub egress_hosts_configured: bool,
    pub strict_deny: bool,
    pub mcp_rules: Vec<AgentMcpRule>,
    /// Selects which enforcement backend the sandboxed child runs under.
    pub backend: SandboxBackend,
    /// Docker backend only: a custom image reference to run instead of the
    /// built-in default. Takes priority over `sandbox_dockerfile` if both
    /// are somehow set (profile loading rejects setting both).
    pub sandbox_image: Option<String>,
    /// Docker backend only: path to a custom Dockerfile to build and run
    /// instead of the built-in default image.
    pub sandbox_dockerfile: Option<String>,
    /// Docker backend only: `docker run --memory` value, e.g. "2g". No cap
    /// when unset.
    pub sandbox_memory: Option<String>,
    /// Docker backend only: `docker run --cpus` value, e.g. "1.5". No cap
    /// when unset.
    pub sandbox_cpus: Option<String>,
    /// Run inside a per-session git worktree.
    pub worktree: bool,
    /// With `worktree`: continue this earlier run's worktree (`--resume`)
    /// instead of creating a new one. Where the agent works, not what it
    /// may do — so not part of the fingerprint.
    pub worktree_resume: Option<String>,
    /// Docker backend only: repo-relative directories backed by a per-repo
    /// volume instead of the host's copy (see `append_isolated_path_mounts`).
    pub sandbox_isolated_paths: Vec<String>,
    /// `[workspace] extra_paths`, unresolved (see `extra_paths`).
    pub workspace_extra_paths: Vec<crate::models::agent::WorkspaceExtraPath>,
    /// The profile's plaintext `[config_env]`, added to the child's
    /// environment underneath everything the sandbox sets. Configuration the
    /// agent sees, not what it may do — so not part of the fingerprint.
    pub config_env: BTreeMap<String, String>,
    /// Local runs: the child variables that get each secret's placeholder,
    /// keyed like `secret_policies`. A secret without an entry uses its own
    /// name. Remote runs use `RemoteProxyConfig::child_env` instead.
    pub child_env_names: HashMap<String, Vec<String>>,
    /// `[mcp_servers]` entries with a `command`, which the run starts for
    /// the agent (see `mcp_stdio`). Their tool rules are in `mcp_rules`.
    pub stdio_mcp_servers: BTreeMap<String, super::mcp_stdio::StdioMcpServerConfig>,
}

/// How a placeholder is represented in a child request and rewritten by the proxy.
#[derive(Debug, Clone)]
pub struct SecretInjection {
    pub header: String,
    pub value_template: String,
}

/// Opaque, control-plane-issued credentials used by the local relay.
/// The token is never placed in the child environment.
#[derive(Clone)]
pub struct RemoteProxyConfig {
    pub proxy_url: String,
    pub session: Arc<RwLock<RemoteProxySessionState>>,
    pub placeholders: HashMap<String, String>,
    /// Maps a profile binding name to its child environment variable names.
    pub child_env: HashMap<String, Vec<String>>,
    pub protocol: RemoteProxyProtocol,
    /// Key-ID-specific public CA cached from the session response. It is pinned
    /// for this child run so a later CA rotation cannot overwrite its trust file.
    pub ca_file: Option<PathBuf>,
    /// Which hosts use the remote proxy. Replaced atomically on session
    /// rotation; the child cannot influence it.
    pub routing: Arc<RwLock<RemoteRouting>>,
}

/// The currently usable remote session. The rotation task replaces this atomically
/// before a new connection is opened; existing tunnels keep their old session.
#[derive(Clone)]
pub struct RemoteProxySessionState {
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub last_rotation_error: Option<String>,
}

impl std::fmt::Debug for RemoteProxySessionState {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteProxySessionState")
            .field("token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .field("last_rotation_error", &self.last_rotation_error)
            .finish()
    }
}

impl RemoteProxyConfig {
    /// Whether traffic to `host` goes through the remote proxy. A missing host
    /// or an unreadable table fails toward the remote proxy, never toward a
    /// direct connection.
    fn routes_remotely(&self, host: Option<&str>) -> bool {
        match (self.routing.read(), host) {
            (Ok(routing), Some(host)) => routing.is_remote(host),
            (Ok(routing), None) => routing.mode == RemoteMode::Full,
            (Err(_), _) => true,
        }
    }

    pub fn routing_mode(&self) -> RemoteMode {
        self.routing
            .read()
            .map(|routing| routing.mode)
            .unwrap_or(RemoteMode::Full)
    }

    /// Never call this for an already-open stream: session rotation only applies
    /// to new HTTP requests and CONNECT handshakes.
    fn token_for_new_connection(&self) -> Result<String> {
        let session = self
            .session
            .read()
            .map_err(|_| anyhow::anyhow!("Agent Proxy session state is unavailable"))?;
        if Utc::now() >= session.expires_at {
            let suffix = session
                .last_rotation_error
                .as_deref()
                .map(|error| format!(" (last rotation attempt failed: {error})"))
                .unwrap_or_default();
            anyhow::bail!("Agent Proxy session expired; a new connection cannot be opened{suffix}");
        }
        Ok(session.token.clone())
    }
}

impl std::fmt::Debug for RemoteProxyConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteProxyConfig")
            .field("proxy_url", &self.proxy_url)
            .field("session", &"[REDACTED]")
            .field("placeholders", &self.placeholders)
            .field("child_env", &self.child_env)
            .field("protocol", &self.protocol)
            .field("ca_file", &self.ca_file)
            .field("routing_mode", &self.routing_mode())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteProxyProtocol {
    Custom,
    ForwardProxyTlsIntercept,
}

impl SecretInjection {
    pub fn bearer() -> Self {
        Self {
            header: "authorization".to_owned(),
            value_template: "Bearer {value}".to_owned(),
        }
    }
}

impl ProxyPolicy {
    /// What kind of agent worktree this run wants, if any.
    pub(crate) fn worktree_request(&self) -> Option<super::worktree::WorktreeRequest> {
        self.worktree.then(|| match &self.worktree_resume {
            Some(name) => super::worktree::WorktreeRequest::Resume(name.clone()),
            None => super::worktree::WorktreeRequest::New,
        })
    }

    pub fn permissive() -> Self {
        Self {
            secret_policies: HashMap::new(),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::new(),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: false,
            strict_deny: false,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        }
    }

    /// Stable SHA-256 identifier for this policy's effective normalized form.
    /// It deliberately excludes secret values and child placeholders.
    pub fn fingerprint(&self) -> String {
        let mut lines = vec![
            format!("egress_configured={}", self.egress_hosts_configured),
            format!("strict_deny={}", self.strict_deny),
            format!("allow_network_listeners={}", self.allow_network_listeners),
            // The sandbox backend and its Docker-specific settings are part
            // of the effective enforcement, not just the egress/secret
            // policy — switching a profile from native to Docker, or
            // swapping its custom image, must change the fingerprint, or
            // an audit record can't tell those materially different runs
            // apart.
            format!("backend={:?}", self.backend),
            format!(
                "sandbox_image={}",
                self.sandbox_image.as_deref().unwrap_or("")
            ),
            format!(
                "sandbox_dockerfile={}",
                self.sandbox_dockerfile.as_deref().unwrap_or("")
            ),
            format!(
                "sandbox_memory={}",
                self.sandbox_memory.as_deref().unwrap_or("")
            ),
            format!(
                "sandbox_cpus={}",
                self.sandbox_cpus.as_deref().unwrap_or("")
            ),
            format!("worktree={}", self.worktree),
            format!(
                "sandbox_isolated_paths={}",
                self.sandbox_isolated_paths.join(",")
            ),
            format!(
                "workspace_extra_paths={}",
                self.workspace_extra_paths
                    .iter()
                    .map(|entry| format!(
                        "{}{}",
                        fingerprint_extra_path(entry.path()),
                        if entry.read_only() { ":ro" } else { "" }
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        ];
        let mut egress = normalize_hosts(self.allowed_egress_hosts.clone())
            .into_iter()
            .collect::<Vec<_>>();
        egress.sort();
        lines.push(format!("egress={}", egress.join(",")));
        let mut denied = normalize_hosts(self.denied_hosts.clone())
            .into_iter()
            .collect::<Vec<_>>();
        denied.sort();
        lines.push(format!("deny={}", denied.join(",")));
        lines.push(format!("deny_read={}", self.denied_read_paths.join(",")));
        lines.push(format!("deny_write={}", self.denied_write_paths.join(",")));

        let mut secret_policies = self.secret_policies.iter().collect::<Vec<_>>();
        secret_policies.sort_by(|(left, _), (right, _)| left.cmp(right));
        for (name, policy) in secret_policies {
            match normalize_secret_http_policy(policy.clone()) {
                SecretHttpPolicy::LegacyHosts(hosts) => {
                    let mut hosts = hosts.into_iter().collect::<Vec<_>>();
                    hosts.sort();
                    lines.push(format!("secret={name};legacy={}", hosts.join(",")));
                }
                SecretHttpPolicy::Rules(rules) => {
                    let mut rules = rules
                        .into_iter()
                        .map(|rule| {
                            let mut hosts = rule.hosts;
                            let mut methods = rule.methods;
                            let mut paths = rule.paths;
                            hosts.sort();
                            methods.sort();
                            paths.sort();
                            format!(
                                "{:?};{};{};{};{}",
                                rule.effect,
                                hosts.join(","),
                                methods.join(","),
                                paths.join(","),
                                fingerprint_conditions(&rule.body, rule.allow_fields.as_deref())
                            )
                        })
                        .collect::<Vec<_>>();
                    rules.sort();
                    lines.push(format!("secret={name};rules={}", rules.join("|")));
                }
            }
        }
        let mut injections = self.secret_injections.iter().collect::<Vec<_>>();
        injections.sort_by(|(left, _), (right, _)| left.cmp(right));
        for (name, injection) in injections {
            lines.push(format!(
                "injection={name};{};{}",
                injection.header.to_ascii_lowercase(),
                injection.value_template
            ));
        }
        let mut mcp_rules = self
            .mcp_rules
            .iter()
            .map(|rule| {
                let mut hosts = rule
                    .hosts
                    .iter()
                    .map(|host| host.trim().to_ascii_lowercase())
                    .collect::<Vec<_>>();
                let mut paths = rule
                    .paths
                    .iter()
                    .map(|path| path.trim().to_owned())
                    .collect::<Vec<_>>();
                let mut tools = rule.tools.clone();
                hosts.sort();
                paths.sort();
                tools.sort();
                format!(
                    "{:?};{};{};{};{}",
                    rule.effect,
                    hosts.join(","),
                    paths.join(","),
                    tools.join(","),
                    fingerprint_conditions(&rule.arguments, rule.allow_fields.as_deref())
                )
            })
            .collect::<Vec<_>>();
        mcp_rules.sort();
        lines.push(format!("mcp_rules={}", mcp_rules.join("|")));
        // What a stdio server runs is part of what the agent may do. Absent
        // for profiles without one, so their fingerprints stay as they were.
        for (name, server) in &self.stdio_mcp_servers {
            let mut env = server
                .env
                .iter()
                .map(|(key, value)| match value {
                    super::mcp_stdio::StdioEnvValue::Plain(value) => format!("{key}={value}"),
                    super::mcp_stdio::StdioEnvValue::FromChildEnv(source) => {
                        format!("{key}=${source}")
                    }
                })
                .collect::<Vec<_>>();
            env.sort();
            lines.push(format!(
                "stdio_mcp={name};{};{};{};{}",
                server.command,
                server.args.join("\u{1f}"),
                env.join(","),
                server.cwd.as_deref().unwrap_or_default()
            ));
        }

        hex::encode(Sha256::digest(lines.join("\n").as_bytes()))
    }
}

#[derive(Clone)]
struct ProxyState {
    secrets: Arc<HashMap<String, String>>,
    policy: ProxyPolicy,
    client: reqwest::Client,
    remote_ca: Option<reqwest::Certificate>,
    certificate_authority: Arc<CertifiedIssuer<'static, KeyPair>>,
    audit_log: Option<ProxyAuditLog>,
    connections: Arc<ActiveConnections>,
    remote: Option<RemoteProxyConfig>,
    mcp_inspection_token: String,
    hook_broker: Option<Arc<HookBroker>>,
    /// Set once the run knows the agent's environment (`enable_mcp_broker`).
    mcp_broker: Arc<RwLock<Option<Arc<super::mcp_stdio::McpBroker>>>>,
    revocation_path: Arc<RwLock<Option<PathBuf>>>,
    /// The address this proxy listens on, so a request addressed to the proxy
    /// itself is refused instead of forwarded back into it.
    listen_address: std::net::SocketAddr,
    /// Replaces real credential values the upstream echoes back in a
    /// response. `None` when no value is held locally (remote sessions).
    redactor: Option<Arc<super::redact::Redactor>>,
    /// Opens the proxy's direct connections, checking what a name resolves to.
    address_guard: AddressGuard,
}

impl ProxyState {
    /// The remote proxy config when this destination must go remote; `None`
    /// for a local session or a host that credential routing sends direct.
    fn remote_for(&self, host: Option<&str>) -> Option<RemoteProxyConfig> {
        self.remote
            .as_ref()
            .filter(|remote| remote.routes_remotely(host))
            .cloned()
    }
}

/// Tracks every accepted proxy and TLS-upgrade task so proxy shutdown closes
/// existing sockets as well as the listening socket.
#[derive(Default)]
struct ActiveConnections {
    inner: Mutex<ActiveConnectionState>,
}

#[derive(Default)]
struct ActiveConnectionState {
    stopped: bool,
    tasks: Vec<JoinHandle<()>>,
}

impl ActiveConnections {
    fn track(&self, task: JoinHandle<()>) {
        let mut state = self.inner.lock().expect("proxy connection lock poisoned");
        if state.stopped {
            task.abort();
        } else {
            state.tasks.push(task);
        }
    }

    fn stop(&self) {
        let mut state = self.inner.lock().expect("proxy connection lock poisoned");
        state.stopped = true;
        for task in state.tasks.drain(..) {
            task.abort();
        }
    }

    fn close_existing(&self) {
        let mut state = self.inner.lock().expect("proxy connection lock poisoned");
        for task in state.tasks.drain(..) {
            task.abort();
        }
    }
}

/// Owns the listener and the temporary trust anchor for exactly one child process.
pub struct Proxy {
    child_env: HashMap<String, String>,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    // Keeping this file alive makes the CA available to the child. Drop removes it.
    ca_file: PathBuf,
    remove_ca_file: bool,
    audit_log: Option<ProxyAuditLog>,
    connections: Arc<ActiveConnections>,
    mcp_inspection_token: String,
    mcp_broker: Arc<RwLock<Option<Arc<super::mcp_stdio::McpBroker>>>>,
    listen_address: std::net::SocketAddr,
    revocation_path: Arc<RwLock<Option<PathBuf>>>,
}

/// Binds the proxy's listener. With rootless Docker on Linux, a Docker run
/// network's gateway address exists only inside rootlesskit's network
/// namespace, so a plain bind fails with "Address not available"; the
/// listener is then created inside that namespace instead.
async fn bind_proxy_listener(bind_address: &str) -> Result<TcpListener> {
    let error = match TcpListener::bind(bind_address).await {
        Ok(listener) => return Ok(listener),
        Err(error) => error,
    };
    #[cfg(target_os = "linux")]
    if error.kind() == std::io::ErrorKind::AddrNotAvailable {
        if let (Some(namespaces), Ok(address)) = (
            super::rootless_netns::rootless_docker_namespaces(),
            bind_address.parse::<std::net::SocketAddr>(),
        ) {
            let listener = tokio::task::spawn_blocking(move || {
                super::rootless_netns::bind_in_netns(&namespaces, address)
            })
            .await
            .context("the rootless Docker namespace helper panicked")?
            .context("could not bind inside rootless Docker's network namespace")?;
            return Ok(TcpListener::from_std(listener)?);
        }
    }
    Err(error.into())
}

impl Proxy {
    #[cfg(test)]
    pub async fn start(
        secrets: HashMap<String, String>,
        policy: ProxyPolicy,
        audit_log: Option<ProxyAuditLog>,
    ) -> Result<Self> {
        Self::start_with_port(secrets, policy, audit_log, None).await
    }

    pub async fn start_with_port(
        secrets: HashMap<String, String>,
        policy: ProxyPolicy,
        audit_log: Option<ProxyAuditLog>,
        proxy_port: Option<u16>,
    ) -> Result<Self> {
        Self::start_inner(
            secrets,
            policy,
            audit_log,
            proxy_port,
            None,
            None,
            false,
            "127.0.0.1",
        )
        .await
    }

    pub async fn start_with_hook(
        secrets: HashMap<String, String>,
        policy: ProxyPolicy,
        audit_log: Option<ProxyAuditLog>,
        proxy_port: Option<u16>,
        hooks: Option<HookBrokerConfig>,
    ) -> Result<Self> {
        Self::start_inner(
            secrets,
            policy,
            audit_log,
            proxy_port,
            None,
            hooks,
            true,
            "127.0.0.1",
        )
        .await
    }

    /// Like `start_with_hook`, but binds the proxy to `bind_host` instead of
    /// loopback. Used by the Docker sandbox backend, which binds the proxy
    /// to a per-run Docker network's gateway address so only the sandboxed
    /// container (not the whole LAN) can reach it.
    pub async fn start_with_hook_and_bind_host(
        secrets: HashMap<String, String>,
        policy: ProxyPolicy,
        audit_log: Option<ProxyAuditLog>,
        proxy_port: Option<u16>,
        hooks: Option<HookBrokerConfig>,
        bind_host: &str,
    ) -> Result<Self> {
        Self::start_inner(
            secrets, policy, audit_log, proxy_port, None, hooks, true, bind_host,
        )
        .await
    }

    pub async fn start_remote_with_port(
        remote: RemoteProxyConfig,
        policy: ProxyPolicy,
        audit_log: Option<ProxyAuditLog>,
        proxy_port: Option<u16>,
    ) -> Result<Self> {
        let placeholders = remote.placeholders.clone();
        Self::start_inner(
            placeholders,
            policy,
            audit_log,
            proxy_port,
            Some(remote),
            None,
            false,
            "127.0.0.1",
        )
        .await
    }

    pub async fn start_remote_with_hook(
        remote: RemoteProxyConfig,
        policy: ProxyPolicy,
        audit_log: Option<ProxyAuditLog>,
        proxy_port: Option<u16>,
        hooks: Option<HookBrokerConfig>,
    ) -> Result<Self> {
        let placeholders = remote.placeholders.clone();
        Self::start_inner(
            placeholders,
            policy,
            audit_log,
            proxy_port,
            Some(remote),
            hooks,
            true,
            "127.0.0.1",
        )
        .await
    }

    /// Like `start_remote_with_hook`, but binds the proxy to `bind_host`
    /// instead of loopback. See `start_with_hook_and_bind_host`.
    pub async fn start_remote_with_hook_and_bind_host(
        remote: RemoteProxyConfig,
        policy: ProxyPolicy,
        audit_log: Option<ProxyAuditLog>,
        proxy_port: Option<u16>,
        hooks: Option<HookBrokerConfig>,
        bind_host: &str,
    ) -> Result<Self> {
        let placeholders = remote.placeholders.clone();
        Self::start_inner(
            placeholders,
            policy,
            audit_log,
            proxy_port,
            Some(remote),
            hooks,
            true,
            bind_host,
        )
        .await
    }

    async fn start_inner(
        secrets: HashMap<String, String>,
        mut policy: ProxyPolicy,
        audit_log: Option<ProxyAuditLog>,
        proxy_port: Option<u16>,
        remote: Option<RemoteProxyConfig>,
        hooks: Option<HookBrokerConfig>,
        hook_mode_set: bool,
        bind_host: &str,
    ) -> Result<Self> {
        if proxy_port == Some(0) {
            anyhow::bail!("--proxy-port must be between 1 and 65535");
        }
        let (certificate_authority, mut ca_file) = create_certificate_authority()?;
        let mut remove_ca_file = true;
        let mut remote_ca_file = None;
        if remote
            .as_ref()
            .is_some_and(|remote| remote.protocol == RemoteProxyProtocol::ForwardProxyTlsIntercept)
        {
            let remote_ca = remote
                .as_ref()
                .and_then(|remote| remote.ca_file.clone())
                .context("remote forward-proxy session did not provide a cached CA file")?;
            if remote
                .as_ref()
                .is_some_and(|remote| remote.routing_mode() == RemoteMode::Credential)
            {
                // Remote-routed hosts are intercepted by the remote proxy, but
                // direct hosts are still intercepted by this relay. The child
                // must trust both CAs, so extend our temporary CA file (which
                // is removed on shutdown) with the remote proxy's public CA.
                let mut bundle = fs::read(&ca_file)?;
                bundle.push(b'\n');
                bundle.extend(fs::read(&remote_ca)?);
                fs::write(&ca_file, bundle).context("failed to write the proxy CA bundle")?;
            } else {
                // The remote listener, not this local relay, presents
                // certificates in full forward-proxy mode. Pass its public CA
                // to the child.
                let _ = fs::remove_file(&ca_file);
                ca_file = remote_ca.clone();
                remove_ca_file = false;
            }
            remote_ca_file = Some(remote_ca);
        }
        if remove_ca_file {
            append_system_roots(&ca_file)?;
        }
        let bind_address = format!("{bind_host}:{}", proxy_port.unwrap_or(0));
        let listener = bind_proxy_listener(&bind_address)
            .await
            .with_context(|| format!("failed to bind credential proxy to {bind_address}"))?;
        let address = listener.local_addr()?;
        let placeholders: HashMap<String, String> = if remote.is_some() {
            secrets
                .into_iter()
                .map(|(_name, placeholder)| (placeholder, String::new()))
                .collect()
        } else {
            secrets
                .into_iter()
                .map(|(name, value)| (placeholder_for(&name), value))
                .collect()
        };
        let remote_placeholders = remote.as_ref().map(|remote| remote.placeholders.clone());
        let child_env_names = match &remote {
            Some(remote) => remote.child_env.clone(),
            None => policy.child_env_names.clone(),
        };
        let remote_binding_names = remote_placeholders.as_ref().map(|placeholders| {
            placeholders
                .iter()
                .map(|(name, placeholder)| (placeholder.clone(), name.clone()))
                .collect::<HashMap<_, _>>()
        });
        policy.secret_policies = policy
            .secret_policies
            .into_iter()
            .map(|(name, secret_policy)| {
                let placeholder = remote_placeholders
                    .as_ref()
                    .and_then(|placeholders| placeholders.get(&name))
                    .cloned()
                    .unwrap_or_else(|| placeholder_for(&name));
                (placeholder, normalize_secret_http_policy(secret_policy))
            })
            .collect();
        policy.secret_injections =
            normalize_injections(policy.secret_injections, remote_placeholders.as_ref())?;
        policy.allowed_egress_hosts = normalize_hosts(policy.allowed_egress_hosts);
        policy.denied_hosts = normalize_hosts(policy.denied_hosts);
        let connections = Arc::new(ActiveConnections::default());
        let mut client_builder = reqwest::Client::builder()
            .no_proxy()
            // A total request timeout would terminate healthy long-lived streams.
            // Keep the existing timeout budget for connecting and for each stalled
            // read instead, so active uploads, downloads, and SSE can continue.
            .connect_timeout(Duration::from_secs(
                REQUEST_TIMEOUT_SECS.get().copied().unwrap_or(30),
            ))
            .read_timeout(Duration::from_secs(
                REQUEST_TIMEOUT_SECS.get().copied().unwrap_or(30),
            ))
            .redirect(reqwest::redirect::Policy::none());
        let remote_ca = if let Some(remote_ca_file) = &remote_ca_file {
            let remote_ca = reqwest::Certificate::from_pem(&fs::read(remote_ca_file)?)?;
            client_builder = client_builder.add_root_certificate(remote_ca.clone());
            Some(remote_ca)
        } else {
            None
        };
        let revocation_path = Arc::new(RwLock::new(None));
        let address_guard = AddressGuard::new(policy.clone(), revocation_path.clone());
        client_builder = client_builder.dns_resolver(address_guard.clone());
        let mcp_broker = Arc::new(RwLock::new(None));
        let redactor = super::redact::Redactor::new(placeholders.iter()).map(Arc::new);
        let state = ProxyState {
            address_guard,
            redactor,
            secrets: Arc::new(placeholders),
            policy,
            // Forwarding must never use proxy variables inherited by Stashbase itself.
            client: client_builder.build()?,
            remote_ca,
            certificate_authority: Arc::new(certificate_authority),
            audit_log: audit_log.clone(),
            connections: connections.clone(),
            remote,
            mcp_inspection_token: Uuid::new_v4().to_string(),
            hook_broker: hooks.map(|hooks| {
                Arc::new(HookBroker {
                    token: Uuid::new_v4().to_string(),
                    client: reqwest::Client::builder()
                        .no_proxy()
                        .default_headers(reqwest::header::HeaderMap::from_iter([(
                            reqwest::header::AUTHORIZATION,
                            format!("Bearer {}", hooks.api_key).parse().unwrap(),
                        )]))
                        .build()
                        .expect("hook broker client must build"),
                    api_key: hooks.api_key,
                    dependency_check: hooks.dependency_check,
                    secret_scan: hooks.secret_scan,
                    agent_hook: hooks.agent_hook,
                    scan_lock: tokio::sync::Mutex::new(()),
                })
            }),
            mcp_broker: mcp_broker.clone(),
            revocation_path: revocation_path.clone(),
            listen_address: address,
        };
        let (shutdown, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(run_listener(listener, state.clone(), shutdown_rx));

        let proxy_url = format!("http://{address}");
        let ca_path = ca_file.to_string_lossy().into_owned();
        let mut child_env = HashMap::from([
            ("HTTP_PROXY".to_owned(), proxy_url.clone()),
            ("HTTPS_PROXY".to_owned(), proxy_url),
            ("http_proxy".to_owned(), format!("http://{address}")),
            ("https_proxy".to_owned(), format!("http://{address}")),
            // Common TLS clients honor one of these paths. Tools that do not cannot use
            // HTTPS interception without manually trusting the temporary CA.
            ("SSL_CERT_FILE".to_owned(), ca_path.clone()),
            ("CURL_CA_BUNDLE".to_owned(), ca_path.clone()),
            ("GIT_SSL_CAINFO".to_owned(), ca_path.clone()),
            ("NODE_EXTRA_CA_CERTS".to_owned(), ca_path),
            (
                "CODEX_CA_CERTIFICATE".to_owned(),
                ca_file.to_string_lossy().into_owned(),
            ),
            // Node's built-in fetch requires this opt-in before it reads proxy variables.
            ("NODE_USE_ENV_PROXY".to_owned(), "1".to_owned()),
            ("NO_PROXY".to_owned(), String::new()),
            ("no_proxy".to_owned(), String::new()),
            // Marks every agent session (native, Docker and remote) so a
            // Stashbase CLI run by the agent never sends telemetry, whatever
            // the profile's egress policy allows.
            ("STASHBASE_SANDBOX".to_owned(), "1".to_owned()),
        ]);
        for placeholder in state.secrets.keys() {
            for env_name in child_env_names_for_placeholder(
                placeholder,
                remote_binding_names.as_ref(),
                &child_env_names,
            ) {
                child_env.insert(env_name, placeholder.clone());
            }
        }
        if hook_mode_set {
            child_env.insert(
                crate::api::dependencies::HOOK_MODE_ENV.to_owned(),
                if state.hook_broker.is_some() {
                    "broker"
                } else {
                    "disabled"
                }
                .to_owned(),
            );
            if let Some(broker) = &state.hook_broker {
                if broker.dependency_check {
                    child_env.insert(
                        crate::api::dependencies::HOOK_BROKER_URL_ENV.to_owned(),
                        format!("http://{address}{DEPENDENCY_HOOK_PATH}"),
                    );
                }
                if broker.dependency_check && broker.agent_hook.is_some() {
                    child_env.insert(
                        AGENT_HOOK_URL_ENV.to_owned(),
                        format!("http://{address}{AGENT_HOOK_PATH}"),
                    );
                }
                if broker.secret_scan.is_some() {
                    child_env.insert(
                        SCAN_BROKER_URL_ENV.to_owned(),
                        format!("http://{address}{SECRET_SCAN_HOOK_PATH}"),
                    );
                }
                child_env.insert(
                    crate::api::dependencies::HOOK_BROKER_TOKEN_ENV.to_owned(),
                    broker.token.clone(),
                );
            }
        }

        if let Some(audit_log) = &audit_log {
            audit_log.record("session_started", None, None, None, None, None, None);
        }

        Ok(Self {
            child_env,
            shutdown: Some(shutdown),
            task: Some(task),
            ca_file,
            remove_ca_file,
            audit_log,
            connections,
            mcp_inspection_token: state.mcp_inspection_token.clone(),
            mcp_broker,
            listen_address: address,
            revocation_path,
        })
    }

    pub fn child_env(&self) -> &HashMap<String, String> {
        &self.child_env
    }

    pub fn mcp_inspection_token(&self) -> &str {
        &self.mcp_inspection_token
    }

    /// Starts serving `servers` to the agent, and returns the variables
    /// `stashbase agent mcp connect` finds the broker by.
    pub fn enable_mcp_broker(
        &self,
        servers: HashMap<String, super::mcp_stdio::StdioServerLaunch>,
    ) -> HashMap<String, String> {
        let broker = super::mcp_stdio::McpBroker::new(servers);
        let env = HashMap::from([
            (
                super::mcp_stdio::MCP_BROKER_URL_ENV.to_owned(),
                format!(
                    "http://{}{}",
                    self.listen_address,
                    super::mcp_stdio::MCP_BROKER_PATH.trim_end_matches('/')
                ),
            ),
            (
                super::mcp_stdio::MCP_BROKER_TOKEN_ENV.to_owned(),
                broker.token().to_owned(),
            ),
        ]);
        *self
            .mcp_broker
            .write()
            .expect("proxy MCP broker lock poisoned") = Some(Arc::new(broker));
        env
    }

    pub fn set_revocation_path(&self, path: PathBuf) {
        *self
            .revocation_path
            .write()
            .expect("proxy revocation path lock poisoned") = Some(path);
    }

    pub async fn stop(mut self) {
        self.connections.stop();
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if let Some(audit_log) = &self.audit_log {
            audit_log.record("session_stopped", None, None, None, None, None, None);
        }
    }

    pub fn trust_ca(&self) -> Result<super::trust::TemporaryCaTrust> {
        super::trust::install(&self.ca_file)
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.connections.stop();
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if self.remove_ca_file {
            let _ = std::fs::remove_file(&self.ca_file);
        }
    }
}

pub(crate) fn placeholder_for(name: &str) -> String {
    format!("**STASHBASE_{name}**")
}

fn secret_name_from_placeholder(placeholder: &str) -> String {
    if let Some(value) = placeholder
        .strip_prefix("**STASHBASE_")
        .and_then(|value| value.strip_suffix("**"))
    {
        return value.to_owned();
    }
    placeholder
        .strip_prefix("${")
        .and_then(|value| value.strip_suffix('}'))
        .unwrap_or(placeholder)
        .to_owned()
}

fn child_env_names_for_placeholder(
    placeholder: &str,
    remote_binding_names: Option<&HashMap<String, String>>,
    child_env_names: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    let binding_name = remote_binding_names
        .and_then(|names| names.get(placeholder))
        .cloned()
        .unwrap_or_else(|| secret_name_from_placeholder(placeholder));
    child_env_names
        .get(&binding_name)
        .cloned()
        .unwrap_or_else(|| vec![binding_name])
}

/// Appends the OS trust roots to the child's CA file. Hosts no rule inspects
/// are tunneled with their real certificate, and many clients (OpenSSL via
/// `SSL_CERT_FILE`, Codex via `CODEX_CA_CERTIFICATE`) treat the file as their
/// whole trust store rather than an addition to it.
fn append_system_roots(ca_file: &Path) -> Result<()> {
    let roots = rustls_native_certs::load_native_certs();
    for error in &roots.errors {
        debug!("could not load a system trust root: {error}");
    }
    let mut bundle = fs::read_to_string(ca_file)?;
    for certificate in roots.certs {
        bundle.push('\n');
        bundle.push_str(&pem_encode_certificate(certificate.as_ref()));
    }
    fs::write(ca_file, bundle).context("failed to write the proxy CA bundle")
}

fn pem_encode_certificate(der: &[u8]) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn create_certificate_authority() -> Result<(CertifiedIssuer<'static, KeyPair>, PathBuf)> {
    let subject = format!("Stashbase Proxy {}", Uuid::new_v4());
    let mut params = CertificateParams::new(vec!["stashbase-proxy.local".to_owned()])?;
    params
        .distinguished_name
        .push(DnType::CommonName, subject.clone());
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate()?)?;
    let path = std::env::temp_dir().join(format!("stashbase-proxy-ca-{}.pem", Uuid::new_v4()));
    std::fs::write(&path, ca.pem()).context("failed to write temporary proxy CA")?;
    Ok((ca, path))
}

/// Returns the control-plane CA used by the standard remote forward proxy.
/// This is public trust material only; no session token or secret is read.
/// Returns valid key-ID-specific CA files already cached locally. A missing
/// cache is expected before the first remote run.
pub fn cached_remote_proxy_ca_files() -> Result<Vec<PathBuf>> {
    let directory = remote_proxy_ca_directory()?;
    if !directory.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = fs::read_dir(&directory)?
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "pem"))
        .collect::<Vec<_>>();
    for path in &files {
        validate_remote_proxy_ca_file(path)?;
    }
    files.sort();
    Ok(files)
}

/// Caches the public CA delivered with a remote forward-proxy session. The
/// backend digest is verified before any file is trusted by a child process.
pub fn provision_remote_proxy_ca(
    certificate: &crate::api::remote_proxy::RemoteProxyCa,
) -> Result<PathBuf> {
    provision_remote_proxy_ca_at(&remote_proxy_ca_directory()?, certificate)
}

fn provision_remote_proxy_ca_at(
    directory: &Path,
    certificate: &crate::api::remote_proxy::RemoteProxyCa,
) -> Result<PathBuf> {
    let actual_sha256 = format!("{:x}", Sha256::digest(certificate.pem.as_bytes()));
    if actual_sha256 != certificate.sha256 {
        anyhow::bail!("Agent Proxy CA digest did not match the session response");
    }
    reqwest::Certificate::from_pem(certificate.pem.as_bytes())
        .context("Agent Proxy session returned an invalid CA PEM")?;

    fs::create_dir_all(&directory).with_context(|| {
        format!(
            "could not create Agent Proxy CA directory at {}",
            directory.display()
        )
    })?;
    #[cfg(unix)]
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;

    let certificate_path = remote_proxy_ca_path(directory, &certificate.key_id)?;
    if validate_remote_proxy_ca_file(&certificate_path).is_ok()
        && fs::read_to_string(&certificate_path)
            .map(|pem| format!("{:x}", Sha256::digest(pem.as_bytes())) == certificate.sha256)
            .unwrap_or(false)
    {
        return Ok(certificate_path);
    }

    write_remote_proxy_ca_file(&certificate_path, certificate.pem.as_bytes())?;
    Ok(certificate_path)
}

fn remote_proxy_ca_path(directory: &Path, key_id: &str) -> Result<PathBuf> {
    if key_id.is_empty()
        || matches!(key_id, "." | "..")
        || !key_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        anyhow::bail!("Agent Proxy session returned an unsafe CA key ID");
    }
    Ok(directory.join(format!("remote-proxy-{key_id}.pem")))
}

fn remote_proxy_ca_directory() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|home| home.join(".stashbase/remote-proxy"))
        .context("could not determine the Stashbase Agent Proxy CA path")
}

fn write_remote_proxy_ca_file(path: &Path, contents: &[u8]) -> Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    fs::write(&temporary, contents).with_context(|| {
        format!(
            "could not write Agent Proxy CA cache at {}",
            temporary.display()
        )
    })?;
    #[cfg(unix)]
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
    fs::rename(&temporary, path).with_context(|| {
        format!(
            "could not update Agent Proxy CA cache at {}",
            path.display()
        )
    })
}

fn validate_remote_proxy_ca_file(path: &Path) -> Result<()> {
    if !path.is_file() {
        anyhow::bail!(
            "Agent Proxy CA certificate was not found at {}",
            path.display()
        );
    }
    reqwest::Certificate::from_pem(&fs::read(path).with_context(|| {
        format!(
            "could not read Agent Proxy CA certificate at {}",
            path.display()
        )
    })?)
    .with_context(|| {
        format!(
            "Agent Proxy CA certificate at {} is not valid PEM",
            path.display()
        )
    })?;
    Ok(())
}

async fn run_listener(
    listener: TcpListener,
    state: ProxyState,
    mut shutdown: oneshot::Receiver<()>,
) {
    let mut revocation_check = tokio::time::interval(Duration::from_millis(50));
    let mut revoked = false;
    let mut allowed_mid_run = HashSet::new();
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            _ = revocation_check.tick(), if !revoked => {
                if state.is_revoked() {
                    state.connections.close_existing();
                    revoked = true;
                }
                for host in state.hosts_allowed_mid_run() {
                    if allowed_mid_run.insert(host.clone()) {
                        state.record_audit("host_allowed_by_user", Some(&host), None, None, None, None);
                    }
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let state = state.clone();
                    let connections = state.connections.clone();
                    let task = tokio::spawn(async move {
                        let service = service_fn(move |request| proxy_request(request, state.clone(), None));
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .with_upgrades()
                            .await;
                    });
                    connections.track(task);
                }
                Err(_) => break,
            }
        }
    }
}

fn proxy_request(
    mut request: Request<Incoming>,
    state: ProxyState,
    connect_authority: Option<String>,
) -> ProxyFuture {
    Box::pin(async move {
        let started = Instant::now();
        if state.is_revoked() {
            state.record_audit(
                "session_revoked",
                None,
                Some(request.method()),
                None,
                Some(StatusCode::BAD_GATEWAY),
                Some(started.elapsed()),
            );
            return Ok(proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "proxy.session_revoked",
                "Agent Proxy session was revoked",
            ));
        }
        if request.method() == Method::CONNECT {
            let authority = request.uri().authority().map(|value| value.to_string());
            let Some(authority) = authority else {
                return Ok(proxy_error_response(
                    StatusCode::BAD_REQUEST,
                    "proxy.invalid_connect",
                    "CONNECT requires an authority",
                ));
            };
            // CONNECT happens before the TLS request headers are available. A
            // secret-only host may therefore open a provisional tunnel, but the
            // intercepted HTTP request still must carry an allowed placeholder
            // unless the host is also ordinary egress.
            if !state.host_allowed_for_connect(Some(host_from_authority(&authority))) {
                debug!(
                    "proxy denied destination: {}",
                    host_from_authority(&authority)
                );
                // The ID lets the user find this block in the audit log.
                let request_id = new_local_request_id();
                state.record_audit_with_request(
                    &request_id,
                    "host_denied",
                    Some(host_from_authority(&authority)),
                    Some(&Method::CONNECT),
                    None,
                    Some(StatusCode::FORBIDDEN),
                    Some(started.elapsed()),
                );
                return Ok(state.policy_denial_response(
                    "proxy.host_not_allowed",
                    &host_denied_message(Some(host_from_authority(&authority))),
                    &request_id,
                    Some(host_from_authority(&authority)),
                ));
            }
            let connect_remote = state.remote_for(Some(host_from_authority(&authority)));
            if let Some(remote) = &connect_remote {
                if let Err(error) = remote.token_for_new_connection() {
                    state.record_audit(
                        "session_expired",
                        Some(host_from_authority(&authority)),
                        Some(&Method::CONNECT),
                        None,
                        Some(StatusCode::SERVICE_UNAVAILABLE),
                        Some(started.elapsed()),
                    );
                    return Ok(proxy_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "proxy.session_expired",
                        &error.to_string(),
                    ));
                }
            }
            // Establish the remote CONNECT before acknowledging the child's CONNECT.
            // Otherwise a rejected or stalled remote proxy produces a misleading local
            // 200 response followed by an unexplained dead tunnel.
            let remote_tunnel = match connect_remote
                .clone()
                .filter(|remote| remote.protocol == RemoteProxyProtocol::ForwardProxyTlsIntercept)
            {
                Some(remote) => match establish_remote_connect(&authority, &remote).await {
                    Ok(upstream) => Some(upstream),
                    Err(error) => {
                        debug!("remote proxy CONNECT setup failed: {error:#}");
                        state.record_audit(
                            "remote_connect_failed",
                            Some(host_from_authority(&authority)),
                            Some(&Method::CONNECT),
                            None,
                            Some(StatusCode::BAD_GATEWAY),
                            Some(started.elapsed()),
                        );
                        return Ok(proxy_error_response(
                            StatusCode::BAD_GATEWAY,
                            "proxy.remote_connect_failed",
                            "Unable to establish Agent Proxy tunnel",
                        ));
                    }
                },
                None => None,
            };
            // A host no rule looks inside of is tunneled as-is, so the client
            // sees the real certificate and any TLS stack works, including ones
            // that only trust the OS store (cargo on macOS, Go, Java). Host
            // policy was already applied above.
            let direct_tunnel = if connect_remote.is_none()
                && !state.needs_interception(host_from_authority(&authority))
            {
                if authority_is_listener(&authority, state.listen_address) {
                    state.record_audit(
                        "loop_blocked",
                        Some(host_from_authority(&authority)),
                        Some(&Method::CONNECT),
                        None,
                        Some(StatusCode::LOOP_DETECTED),
                        Some(started.elapsed()),
                    );
                    return Ok(proxy_error_response(
                        StatusCode::LOOP_DETECTED,
                        "proxy.loop_detected",
                        "CONNECT target is the Agent Proxy itself",
                    ));
                }
                let target =
                    split_authority(&authority, true).unwrap_or_else(|| (authority.clone(), 443));
                match state.address_guard.connect(&target.0, target.1).await {
                    Ok(stream) => Some(stream),
                    Err(error) => {
                        if let Some(denied) = AddressDenied::find(&error) {
                            return Ok(state.address_denied_response(
                                denied,
                                &new_local_request_id(),
                                Some(host_from_authority(&authority)),
                                &Method::CONNECT,
                                None,
                                started,
                            ));
                        }
                        debug!("direct CONNECT to {authority} failed: {error:#}");
                        state.record_audit(
                            "connect_failed",
                            Some(host_from_authority(&authority)),
                            Some(&Method::CONNECT),
                            None,
                            Some(StatusCode::BAD_GATEWAY),
                            Some(started.elapsed()),
                        );
                        return Ok(proxy_error_response(
                            StatusCode::BAD_GATEWAY,
                            "proxy.connect_failed",
                            &format!("Unable to connect to {authority}"),
                        ));
                    }
                }
            } else {
                None
            };
            state.record_audit(
                if direct_tunnel.is_some() {
                    "connect_tunneled"
                } else {
                    "connect_allowed"
                },
                Some(host_from_authority(&authority)),
                Some(&Method::CONNECT),
                None,
                Some(StatusCode::OK),
                Some(started.elapsed()),
            );
            let connections = state.connections.clone();
            let connection_state = state.clone();
            let task = tokio::spawn(async move {
                match hyper::upgrade::on(&mut request).await {
                    Ok(upgraded) => {
                        if let Some(upstream) = remote_tunnel {
                            if let Err(error) = tunnel_remote_connect(
                                upgraded,
                                authority,
                                upstream,
                                connection_state,
                            )
                            .await
                            {
                                debug!("remote proxy CONNECT tunnel failed: {error:#}");
                            }
                        } else if let Some(mut upstream) = direct_tunnel {
                            let mut child = TokioIo::new(upgraded);
                            let _ = copy_bidirectional(&mut child, &mut upstream).await;
                        } else {
                            let _ =
                                serve_tls_connection(upgraded, authority, connection_state).await;
                        }
                    }
                    Err(_) => connection_state.record_audit(
                        "connect_upgrade_failed",
                        Some(host_from_authority(&authority)),
                        Some(&Method::CONNECT),
                        None,
                        None,
                        None,
                    ),
                }
            });
            connections.track(task);
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .body(full_body(Bytes::new()))
                .unwrap());
        }

        if connect_authority.is_none() {
            if let Some(name) = request
                .uri()
                .path()
                .strip_prefix(super::mcp_stdio::MCP_BROKER_PATH)
                .map(str::to_owned)
            {
                return Ok(handle_mcp_broker(request, &name, &state));
            }
        }
        if request.uri().path() == DEPENDENCY_HOOK_PATH {
            return Ok(handle_dependency_hook(request, &state).await);
        }
        if request.uri().path() == AGENT_HOOK_PATH {
            return Ok(handle_agent_hook(request, &state, started).await);
        }
        if let Some(mode) = request
            .uri()
            .path()
            .strip_prefix(SECRET_SCAN_HOOK_PATH)
            .map(str::to_owned)
        {
            return Ok(handle_secret_scan_hook(request, &mode, &state, started).await);
        }

        let request_id = new_local_request_id();
        // A plain request to the proxy's own address (e.g. the Docker
        // backend's firewall check, `curl http://<gateway>:<port>/`) takes its
        // target from the Host header. Forwarding it would connect back to
        // this listener, again and again, until file descriptors run out.
        if connect_authority.is_none()
            && upstream_authority(&request, None).is_ok_and(|authority| {
                authority_is_listener(&authority, state.listen_address)
                    || (request.uri().authority().is_none()
                        && reached_through_forwarded_port(&authority, state.listen_address))
            })
        {
            state.record_audit_with_request(
                &request_id,
                "loop_blocked",
                request_host(&request, None).as_deref(),
                Some(request.method()),
                None,
                Some(StatusCode::LOOP_DETECTED),
                Some(started.elapsed()),
            );
            return Ok(proxy_error_response_with_id(
                StatusCode::LOOP_DETECTED,
                "proxy.loop_detected",
                "Agent Proxy does not forward requests addressed to itself",
                Some(&request_id),
            ));
        }
        let host = request_host(&request, connect_authority.as_deref());
        // The agent controls its own environment, so the STASHBASE_SANDBOX
        // marker alone cannot keep telemetry out of an agent session. Every
        // request of a local session passes through this proxy, so refuse the
        // CLI's telemetry POST here, ahead of any egress policy.
        if crate::telemetry::send::is_telemetry_request(
            crate::telemetry::send::destination_host().as_deref(),
            host.as_deref(),
            request.method().as_str(),
            request.uri().path(),
        ) {
            state.record_audit_with_request(
                &request_id,
                "telemetry_blocked",
                host.as_deref(),
                Some(request.method()),
                None,
                Some(StatusCode::FORBIDDEN),
                Some(started.elapsed()),
            );
            return Ok(proxy_error_response_with_id(
                StatusCode::FORBIDDEN,
                "proxy.telemetry_not_allowed",
                "Agent Proxy never forwards Stashbase telemetry from an agent session",
                Some(&request_id),
            ));
        }
        if state.host_is_denied(host.as_deref()) {
            debug!(
                "proxy denied destination: {}",
                host.as_deref().unwrap_or("unknown")
            );
            state.record_audit_with_request(
                &request_id,
                "host_denied",
                host.as_deref(),
                Some(request.method()),
                None,
                Some(StatusCode::FORBIDDEN),
                Some(started.elapsed()),
            );
            return Ok(state.policy_denial_response(
                "proxy.host_not_allowed",
                &host_denied_message(host.as_deref()),
                &request_id,
                host.as_deref(),
            ));
        }
        // Secret-rule hosts pass here even when absent from `egress_hosts`; the
        // check after placeholder resolution still requires that secret.
        if state.policy.egress_hosts_configured
            && !host.as_deref().is_some_and(|host| {
                policy_allows_connect(&state.policy, host) || state.host_allowed_mid_run(host)
            })
        {
            state.record_audit_with_request(
                &request_id,
                "host_denied",
                host.as_deref(),
                Some(request.method()),
                None,
                Some(StatusCode::FORBIDDEN),
                Some(started.elapsed()),
            );
            return Ok(state.policy_denial_response(
                "proxy.host_not_allowed",
                &host_denied_message(host.as_deref()),
                &request_id,
                host.as_deref(),
            ));
        }
        if contains_unknown_placeholder(&request, &state) {
            state.record_audit_with_request(
                &request_id,
                "unknown_placeholder",
                host.as_deref(),
                Some(request.method()),
                None,
                Some(StatusCode::FORBIDDEN),
                Some(started.elapsed()),
            );
            return Ok(proxy_error_response_with_id(
                StatusCode::FORBIDDEN,
                "proxy.placeholder_not_allowed",
                "Agent Proxy received an unknown credential placeholder",
                Some(&request_id),
            ));
        }
        let (secret_name, pending_credential) =
            match replace_placeholder(&mut request, &state, host.as_deref()) {
                Ok(Some(credential)) => (Some(credential.secret_name), credential.pending),
                Ok(None) => (None, None),
                Err(denial) => {
                    debug!(
                        "proxy denied credential injection for destination: {}",
                        host.as_deref().unwrap_or("unknown")
                    );
                    // The path lets `agent allow` suggest a rule from the event.
                    state.record_mcp_tool_with_request(
                        &request_id,
                        denial.audit_action,
                        None,
                        host.as_deref(),
                        Some(request.uri().path()),
                        Some(request.method()),
                        Some(&denial.secret_name),
                        Some(StatusCode::FORBIDDEN),
                        Some(started.elapsed()),
                        None,
                    );
                    return Ok(state.policy_denial_response(
                        "proxy.credential_not_allowed",
                        &denial.message(),
                        &request_id,
                        host.as_deref(),
                    ));
                }
            };
        // A server shared by many sites picks one by the name in the request,
        // so that name has to be the destination the credential was allowed for.
        if secret_name.is_some() && names_another_host(&request, host.as_deref()) {
            state.record_audit_with_request(
                &request_id,
                "credential_host_mismatch",
                host.as_deref(),
                Some(request.method()),
                secret_name.as_deref(),
                Some(StatusCode::MISDIRECTED_REQUEST),
                Some(started.elapsed()),
            );
            return Ok(proxy_error_response_with_id(
                StatusCode::MISDIRECTED_REQUEST,
                "proxy.credential_host_mismatch",
                "Agent Proxy applies credentials only when the Host header names the destination. Remove the custom Host header.",
                Some(&request_id),
            ));
        }
        // A credential sent over plain HTTP would cross the network readable
        // by anyone on the path. Loopback stays allowed for local servers.
        // Only credentials this proxy injects: in remote mode the Agent Proxy
        // server applies them and decides how it reaches the destination.
        if secret_name.is_some()
            && state.remote_for(host.as_deref()).is_none()
            && sends_in_plaintext(
                request.uri().scheme_str(),
                connect_authority.is_some(),
                host.as_deref(),
            )
        {
            state.record_audit_with_request(
                &request_id,
                "credential_plaintext_refused",
                host.as_deref(),
                Some(request.method()),
                secret_name.as_deref(),
                Some(StatusCode::FORBIDDEN),
                Some(started.elapsed()),
            );
            return Ok(proxy_error_response_with_id(
                StatusCode::FORBIDDEN,
                "proxy.credential_requires_https",
                "Agent Proxy applies credentials only over HTTPS. Use an https:// URL for this destination.",
                Some(&request_id),
            ));
        }
        // A per-secret host is not general egress. It is permitted only when
        // this request carries that secret's configured placeholder; all other
        // traffic must be explicitly listed in `egress_hosts`.
        if secret_name.is_none() && !state.host_allowed_for_ordinary_request(host.as_deref()) {
            state.record_audit_with_request(
                &request_id,
                "host_denied",
                host.as_deref(),
                Some(request.method()),
                None,
                Some(StatusCode::FORBIDDEN),
                Some(started.elapsed()),
            );
            return Ok(state.policy_denial_response(
                "proxy.host_not_allowed",
                &host_denied_message(host.as_deref()),
                &request_id,
                host.as_deref(),
            ));
        }
        let remote = state.remote_for(host.as_deref());
        // Credential routing sends this host direct, so the remote proxy never
        // sees the request and cannot resolve the placeholder. Refuse instead of
        // forwarding a placeholder (or a personal credential reference) upstream.
        if secret_name.is_some() && state.remote.is_some() && remote.is_none() {
            state.record_audit_with_request(
                &request_id,
                "credential_host_not_routed",
                host.as_deref(),
                Some(request.method()),
                secret_name.as_deref(),
                Some(StatusCode::FORBIDDEN),
                Some(started.elapsed()),
            );
            return Ok(proxy_error_response_with_id(
                StatusCode::FORBIDDEN,
                "proxy.credential_host_not_routed",
                "This destination is not routed through the Agent Proxy, so the credential cannot be applied.",
                Some(&request_id),
            ));
        }
        if let Some(remote) = &remote {
            if let Err(error) = remote.token_for_new_connection() {
                state.record_audit_with_request(
                    &request_id,
                    "session_expired",
                    host.as_deref(),
                    Some(request.method()),
                    secret_name.as_deref(),
                    Some(StatusCode::SERVICE_UNAVAILABLE),
                    Some(started.elapsed()),
                );
                return Ok(proxy_error_response_with_id(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "proxy.session_expired",
                    &error.to_string(),
                    Some(&request_id),
                ));
            }
        }
        let mcp_path = request.uri().path().to_owned();
        let is_mcp_endpoint =
            !matching_mcp_rules(&state.policy, host.as_deref(), &mcp_path).is_empty();
        // An upgraded connection is copied as is, past the tool rules. MCP over
        // HTTP has no use for one, and a server is free to ignore the offer.
        if is_mcp_endpoint {
            for name in ["upgrade", "connection", "http2-settings"] {
                request.headers_mut().remove(name);
            }
        }
        // Reqwest deliberately does not support HTTP upgrade responses. Coding agents
        // such as Codex use a WSS connection for streaming, so tunnel an upgraded
        // connection after applying the same destination and placeholder checks.
        if is_upgrade_request(&request) {
            if let Some(remote) = remote.clone() {
                return forward_remote_upgrade(
                    request,
                    state,
                    remote,
                    connect_authority,
                    host,
                    secret_name,
                    started,
                )
                .await;
            }
            return forward_upgrade(
                request,
                state,
                connect_authority,
                host,
                secret_name,
                started,
            )
            .await;
        }
        let url = match request_url(&request, connect_authority.as_deref()) {
            Ok(url) => url,
            Err(_) => {
                state.record_audit_with_request(
                    &request_id,
                    "request_invalid",
                    host.as_deref(),
                    Some(request.method()),
                    secret_name.as_deref(),
                    Some(StatusCode::BAD_REQUEST),
                    Some(started.elapsed()),
                );
                return Ok(proxy_error_response_with_id(
                    StatusCode::BAD_REQUEST,
                    "proxy.request_invalid",
                    "Unable to determine request URL",
                    Some(&request_id),
                ));
            }
        };
        let method = request.method().clone();
        let mcp_inspection =
            is_authorized_mcp_inspection(request.headers(), &state.mcp_inspection_token);
        request.headers_mut().remove(MCP_INSPECTION_HEADER);
        let mut headers = request.headers().clone();
        // Only POST bodies go through the tool rules, so nothing else may carry one.
        if is_mcp_endpoint
            && method != Method::POST
            && (![Method::GET, Method::HEAD, Method::OPTIONS, Method::DELETE].contains(&method)
                || !hyper::body::Body::is_end_stream(request.body()))
        {
            state.record_mcp_tool_with_request(
                &request_id,
                "mcp_tool_denied",
                None,
                host.as_deref(),
                Some(&mcp_path),
                Some(&method),
                None,
                Some(StatusCode::FORBIDDEN),
                Some(started.elapsed()),
                Some("mcp_method_denied"),
            );
            return Ok(proxy_error_response_with_id(
                StatusCode::FORBIDDEN,
                "proxy.mcp_tool_not_allowed",
                "MCP messages must be sent to this endpoint with POST",
                Some(&request_id),
            ));
        }
        let mut mcp_method = None;
        let mut mcp_tool_for_audit = None;
        // `Incoming` is converted into a data stream without collecting it. Reqwest
        // applies chunked transfer encoding when no content length is available, so
        // streaming uploads retain their incremental delivery to the upstream.
        let request_bytes = Arc::new(AtomicU64::new(0));
        let request_byte_counter = request_bytes.clone();
        let mcp_request = is_mcp_endpoint && method == Method::POST;
        // Ok holds a buffered body; Err keeps the body for streaming.
        let incoming = request.into_body();
        let buffered: std::result::Result<Bytes, Incoming> =
            if let Some(pending) = &pending_credential {
                // Body conditions decide this credential: read the body, bounded,
                // and evaluate it before the credential header is injected.
                let bytes = http_body_util::Limited::new(incoming, BODY_CONDITION_MAX_BYTES)
                    .collect()
                    .await
                    .map(|body| body.to_bytes());
                let mut parsed = None;
                let body_state = match &bytes {
                    Ok(bytes) => read_request_body(
                        header_str(&headers, hyper::header::CONTENT_TYPE),
                        header_str(&headers, hyper::header::CONTENT_ENCODING),
                        bytes,
                        &mut parsed,
                    ),
                    Err(_) => RequestBody::Unreadable("size"),
                };
                let authorization = secret_authorization(
                    &state.policy,
                    &pending.placeholder,
                    host.as_deref(),
                    &method,
                    &mcp_path,
                    &body_state,
                );
                match (bytes, authorization_allows(&authorization)) {
                    (Ok(bytes), true) => {
                        headers.insert(pending.header_name.clone(), pending.value.clone());
                        Ok(bytes)
                    }
                    (_, _) => {
                        let (detail, reason) = authorization
                            .map(|authorization| (authorization.detail, authorization.reason))
                            .unwrap_or_default();
                        let denial = CredentialDenial {
                            secret_name: secret_name.clone().unwrap_or_default(),
                            audit_action: "credential_rule_denied",
                            detail,
                        };
                        state.record_mcp_tool_with_request(
                            &request_id,
                            denial.audit_action,
                            None,
                            host.as_deref(),
                            Some(&mcp_path),
                            Some(&method),
                            Some(&denial.secret_name),
                            Some(StatusCode::FORBIDDEN),
                            Some(started.elapsed()),
                            reason.as_deref(),
                        );
                        return Ok(state.policy_denial_response(
                            "proxy.credential_not_allowed",
                            &denial.message(),
                            &request_id,
                            host.as_deref(),
                        ));
                    }
                }
            } else if mcp_request {
                match incoming.collect().await {
                    Ok(body) => Ok(body.to_bytes()),
                    Err(_) => {
                        return Ok(proxy_error_response_with_id(
                            StatusCode::BAD_REQUEST,
                            "proxy.mcp_request_invalid",
                            "Unable to read MCP request body",
                            Some(&request_id),
                        ));
                    }
                }
            } else {
                Err(incoming)
            };
        let body = match buffered {
            Ok(bytes) if mcp_request => {
                let mcp_tool = mcp_tool_name(&bytes);
                if let Err(denial) =
                    authorize_mcp_request(&bytes, &state.policy, host.as_deref(), &mcp_path)
                {
                    state.record_mcp_tool_with_request(
                        &request_id,
                        "mcp_tool_denied",
                        mcp_tool.as_deref(),
                        host.as_deref(),
                        Some(&mcp_path),
                        Some(&method),
                        None,
                        Some(StatusCode::FORBIDDEN),
                        Some(started.elapsed()),
                        Some(&denial.reason),
                    );
                    return Ok(if denial.is_policy() {
                        state.policy_denial_response(
                            "proxy.mcp_tool_not_allowed",
                            &denial.message,
                            &request_id,
                            host.as_deref(),
                        )
                    } else {
                        proxy_error_response_with_id(
                            StatusCode::FORBIDDEN,
                            "proxy.mcp_tool_not_allowed",
                            &denial.message,
                            Some(&request_id),
                        )
                    });
                }
                mcp_method = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .and_then(|value| {
                        value
                            .get("method")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    });
                if mcp_method.as_deref() == Some("tools/call") {
                    mcp_tool_for_audit = mcp_tool;
                }
                request_bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                reqwest::Body::from(bytes)
            }
            Ok(bytes) => {
                // Forward exactly the bytes that were evaluated.
                request_bytes.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                reqwest::Body::from(bytes)
            }
            Err(incoming) => {
                reqwest::Body::wrap_stream(incoming.into_data_stream().map(move |chunk| {
                    if let Ok(bytes) = &chunk {
                        request_byte_counter.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    }
                    chunk
                }))
            }
        };

        let destination_url = if let Some(remote) = remote
            .as_ref()
            .filter(|remote| remote.protocol == RemoteProxyProtocol::Custom)
        {
            headers.remove("x-stashbase-target");
            headers.remove("x-stashbase-session");
            let token = match remote.token_for_new_connection() {
                Ok(token) => token,
                Err(error) => {
                    return Ok(proxy_error_response_with_id(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "proxy.session_expired",
                        &error.to_string(),
                        Some(&request_id),
                    ))
                }
            };
            headers.insert(
                "x-stashbase-target",
                HeaderValue::from_str(url.as_str()).unwrap(),
            );
            let token = match HeaderValue::from_str(&token) {
                Ok(token) => token,
                Err(_) => {
                    return Ok(proxy_error_response_with_id(
                        StatusCode::BAD_GATEWAY,
                        "proxy.session_invalid",
                        "Agent Proxy returned an invalid session token",
                        Some(&request_id),
                    ))
                }
            };
            headers.insert("x-stashbase-session", token);
            let proxy = match reqwest::Url::parse(&remote.proxy_url) {
                Ok(proxy) => proxy,
                Err(_) => {
                    return Ok(proxy_error_response_with_id(
                        StatusCode::BAD_GATEWAY,
                        "proxy.session_invalid",
                        "Agent Proxy returned an invalid proxy URL",
                        Some(&request_id),
                    ))
                }
            };
            // This is a forward request to the remote proxy, not the original
            // destination. Keeping the child's Host header sends the wrong virtual
            // host for ordinary (non-upgrade) requests.
            let proxy_host = match proxy_host_header(&proxy) {
                Ok(value) => value,
                Err(_) => {
                    return Ok(proxy_error_response_with_id(
                        StatusCode::BAD_GATEWAY,
                        "proxy.session_invalid",
                        "Agent Proxy returned an invalid proxy URL",
                        Some(&request_id),
                    ))
                }
            };
            headers.insert(hyper::header::HOST, proxy_host);
            remote.proxy_url.clone()
        } else {
            url.to_string()
        };
        let client = match remote
            .as_ref()
            .filter(|remote| remote.protocol == RemoteProxyProtocol::ForwardProxyTlsIntercept)
        {
            Some(remote) => match remote_forward_client(remote, state.remote_ca.as_ref()) {
                Ok(client) => client,
                Err(error) => {
                    return Ok(proxy_error_response_with_id(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "proxy.session_unavailable",
                        &error.to_string(),
                        Some(&request_id),
                    ))
                }
            },
            None => state.client.clone(),
        };
        // Let the client negotiate an encoding it can decode, so a response
        // to an injected credential can be read and redacted. (`reqwest`
        // decompresses only when it set Accept-Encoding itself.)
        let redactor = state.redactor.clone();
        if redactor.is_some() && secret_name.is_some() {
            headers.remove(hyper::header::ACCEPT_ENCODING);
        }
        match client
            .request(method.clone(), destination_url)
            .headers(headers)
            .body(body)
            .send()
            .await
        {
            Ok(upstream) => {
                let status = upstream.status();
                let mut headers = upstream.headers().clone();
                // A body still encoded here (an encoding the client can't
                // decode) can't be scanned for a reflected credential.
                let encoded = body_is_encoded(&headers);
                if redactor.is_some() && encoded && secret_name.is_some() {
                    state.record_audit_with_request(
                        &request_id,
                        "credential_response_unreadable",
                        host.as_deref(),
                        Some(&method),
                        secret_name.as_deref(),
                        Some(StatusCode::BAD_GATEWAY),
                        Some(started.elapsed()),
                    );
                    return Ok(proxy_error_response_with_id(
                        StatusCode::BAD_GATEWAY,
                        "proxy.response_not_inspectable",
                        RESPONSE_NOT_INSPECTABLE,
                        Some(&request_id),
                    ));
                }
                let redactor = redactor.filter(|_| !encoded);
                let redaction_audit = RedactionAudit {
                    audit_log: state.audit_log.clone(),
                    host: host.clone(),
                    method: method.clone(),
                    secret_name: secret_name.clone(),
                    status,
                    request_id: request_id.clone(),
                };
                if let Some(redactor) = &redactor {
                    if redact_headers(redactor, &mut headers) {
                        redaction_audit.record();
                    }
                    // Replacing a value changes the body's length.
                    headers.remove(hyper::header::CONTENT_LENGTH);
                }
                let content_type = headers
                    .get(CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_ascii_lowercase);
                let filter_mcp_list = mcp_method.as_deref() == Some("tools/list")
                    && is_mcp_endpoint
                    && !mcp_inspection;
                let mcp_json_response = filter_mcp_list
                    && content_type
                        .as_deref()
                        .is_some_and(|value| value.contains("application/json"));
                let mcp_sse_response = filter_mcp_list
                    && content_type
                        .as_deref()
                        .is_some_and(|value| value.contains("text/event-stream"));
                if mcp_json_response {
                    let response_bytes = match upstream.bytes().await {
                        Ok(bytes) => filter_mcp_tools_list_response(
                            &bytes,
                            &state.policy,
                            host.as_deref(),
                            &mcp_path,
                        )
                        .unwrap_or(bytes),
                        Err(error) => {
                            return Ok(proxy_error_response_with_id(
                                StatusCode::BAD_GATEWAY,
                                "proxy.mcp_response_invalid",
                                &format!("Unable to read MCP tools/list response: {error}"),
                                Some(&request_id),
                            ));
                        }
                    };
                    let response_bytes = match redactor
                        .as_ref()
                        .and_then(|redactor| redactor.redact(&response_bytes))
                    {
                        Some(clean) => {
                            redaction_audit.record();
                            Bytes::from(clean)
                        }
                        None => response_bytes,
                    };
                    request_bytes.fetch_add(response_bytes.len() as u64, Ordering::Relaxed);
                    headers.remove("content-length");
                    let mut response = Response::builder()
                        .status(status)
                        .body(full_body(response_bytes))
                        .unwrap();
                    *response.headers_mut() = headers;
                    return Ok(response);
                }
                if mcp_sse_response {
                    headers.remove("content-length");
                    let action = if secret_name.is_some() {
                        "injected"
                    } else {
                        "forwarded"
                    };
                    let filtered = McpToolsListSseStream::new(
                        redact_stream(upstream.bytes_stream(), redactor, redaction_audit),
                        state.policy.clone(),
                        host.clone(),
                        mcp_path.clone(),
                    );
                    let body = StreamBody::new(AuditedResponseStream::new(
                        filtered,
                        request_bytes,
                        state.audit_log.clone(),
                        request_id,
                        action,
                        host,
                        None,
                        method,
                        secret_name,
                        None,
                        status,
                        started,
                    ))
                    .boxed_unsync();
                    let mut response = Response::builder().status(status).body(body).unwrap();
                    *response.headers_mut() = headers;
                    return Ok(response);
                }
                // Do not await `bytes()`: forwarding this stream lets clients observe
                // each upstream chunk (including SSE events) as it arrives.
                let action = if secret_name.is_some() {
                    "injected"
                } else {
                    "forwarded"
                };
                let audit_action = if mcp_tool_for_audit.is_some() {
                    "mcp_tool_call"
                } else {
                    action
                };
                let body = StreamBody::new(AuditedResponseStream::new(
                    redact_stream(upstream.bytes_stream(), redactor, redaction_audit),
                    request_bytes,
                    state.audit_log.clone(),
                    request_id,
                    audit_action,
                    host.clone(),
                    mcp_tool_for_audit.as_ref().map(|_| mcp_path.clone()),
                    method.clone(),
                    secret_name.clone(),
                    mcp_tool_for_audit,
                    status,
                    started,
                ))
                .boxed_unsync();
                let mut response = Response::builder().status(status).body(body).unwrap();
                *response.headers_mut() = headers;
                Ok(response)
            }
            Err(error) => {
                if let Some(denied) = AddressDenied::find(&error) {
                    return Ok(state.address_denied_response(
                        denied,
                        &request_id,
                        host.as_deref(),
                        &method,
                        secret_name.as_deref(),
                        started,
                    ));
                }
                debug!(
                    "proxy could not forward request to destination: {}",
                    host.as_deref().unwrap_or("unknown")
                );
                state.record_audit_with_request(
                    &request_id,
                    upstream_error_action(&error),
                    host.as_deref(),
                    Some(&method),
                    secret_name.as_deref(),
                    Some(StatusCode::BAD_GATEWAY),
                    Some(started.elapsed()),
                );
                Ok(proxy_error_response_with_id(
                    StatusCode::BAD_GATEWAY,
                    &format!("proxy.{}", upstream_error_action(&error)),
                    "Unable to forward Agent Proxy request",
                    Some(&request_id),
                ))
            }
        }
    })
}

/// Upgrades an authorized `agent mcp connect` request to a raw stream and
/// relays it to a freshly started stdio server (see `mcp_stdio`).
fn handle_mcp_broker(
    mut request: Request<Incoming>,
    name: &str,
    state: &ProxyState,
) -> Response<ProxyBody> {
    let broker = state
        .mcp_broker
        .read()
        .expect("proxy MCP broker lock poisoned")
        .clone();
    let Some(broker) = broker else {
        return proxy_error_response(
            StatusCode::NOT_FOUND,
            "proxy.mcp_broker_not_enabled",
            "No stdio MCP servers are enabled for this run",
        );
    };
    let token = request
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if request.method() != Method::GET
        || request.uri().query().is_some()
        || token != Some(broker.token.as_str())
    {
        return proxy_error_response(
            StatusCode::UNAUTHORIZED,
            "proxy.mcp_broker_unauthorized",
            "MCP broker request is not authorized for this run",
        );
    }
    let Some(launch) = broker.servers.get(name).cloned() else {
        return proxy_error_response(
            StatusCode::NOT_FOUND,
            "proxy.mcp_server_not_found",
            &format!("No stdio MCP server named '{name}' in this run's profile"),
        );
    };
    let upgrade = request
        .headers()
        .get(hyper::header::UPGRADE)
        .and_then(|value| value.to_str().ok());
    if !upgrade
        .is_some_and(|value| value.eq_ignore_ascii_case(super::mcp_stdio::MCP_UPGRADE_PROTOCOL))
    {
        return proxy_error_response(
            StatusCode::UPGRADE_REQUIRED,
            "proxy.mcp_broker_upgrade_required",
            "MCP broker requests must upgrade the connection",
        );
    }
    let name = name.to_owned();
    let relay_state = state.clone();
    let task = tokio::spawn(async move {
        let upgraded = match hyper::upgrade::on(&mut request).await {
            Ok(upgraded) => upgraded,
            Err(error) => {
                debug!("MCP broker upgrade failed: {error:#}");
                return;
            }
        };
        let host = Some(crate::models::agent::STDIO_MCP_HOST);
        let path = super::mcp_stdio::rule_path(&name);
        relay_state.record_audit("mcp_server_started", host, None, Some(&name), None, None);
        let result = super::mcp_stdio::serve(
            TokioIo::new(upgraded),
            &name,
            &launch,
            &relay_state.policy,
            |event, elapsed| {
                let request_id = new_local_request_id();
                match event {
                    super::mcp_stdio::RelayEvent::ToolCalled { tool } => relay_state
                        .record_mcp_tool_with_request(
                            &request_id,
                            "mcp_tool_call",
                            Some(tool),
                            host,
                            Some(&path),
                            None,
                            None,
                            None,
                            Some(elapsed),
                            None,
                        ),
                    super::mcp_stdio::RelayEvent::ToolRefused { tool, denial } => relay_state
                        .record_mcp_tool_with_request(
                            &request_id,
                            "mcp_tool_denied",
                            tool,
                            host,
                            Some(&path),
                            None,
                            None,
                            Some(StatusCode::FORBIDDEN),
                            Some(elapsed),
                            Some(&denial.reason),
                        ),
                }
            },
        )
        .await;
        if let Err(error) = &result {
            debug!("stdio MCP server '{name}' ended: {error:#}");
        }
        relay_state.record_audit("mcp_server_stopped", host, None, Some(&name), None, None);
    });
    state.connections.track(task);
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(hyper::header::CONNECTION, "upgrade")
        .header(
            hyper::header::UPGRADE,
            super::mcp_stdio::MCP_UPGRADE_PROTOCOL,
        )
        .body(full_body(Bytes::new()))
        .unwrap()
}

async fn handle_dependency_hook(
    request: Request<Incoming>,
    state: &ProxyState,
) -> Response<ProxyBody> {
    let Some(broker) = state
        .hook_broker
        .as_ref()
        .filter(|broker| broker.dependency_check && broker.authorized(&request))
    else {
        return proxy_error_response(
            StatusCode::FORBIDDEN,
            "proxy.dependency_hook_not_allowed",
            "Dependency hook route is not enabled for this run",
        );
    };
    let client = &broker.client;
    let body = match request.into_body().collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => {
            return proxy_error_response(
                StatusCode::BAD_REQUEST,
                "proxy.invalid_body",
                "Invalid dependency hook request",
            )
        }
    };
    let response = match client
        .post(format!(
            "{}/v1/dependencies/check",
            crate::api::client::get_api_url()
        ))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => {
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "proxy.dependency_hook_failed",
                "Dependency check request failed",
            )
        }
    };
    let status = response.status();
    let content_type = response.headers().get("content-type").cloned();
    let body = match response.bytes().await {
        Ok(body) => body,
        Err(_) => {
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "proxy.dependency_hook_failed",
                "Dependency check response failed",
            )
        }
    };
    let mut builder = Response::builder().status(status);
    if let Some(content_type) = content_type {
        builder = builder.header("content-type", content_type);
    }
    builder.body(full_body(body)).unwrap()
}

/// Keeps at most `limit` bytes of `reader`, discarding the rest as it
/// arrives. The scan's output size is agent-controlled, and draining (rather
/// than stopping) keeps the child from blocking on a full pipe.
async fn read_capped(mut reader: impl tokio::io::AsyncRead + Unpin, limit: usize) -> Vec<u8> {
    use tokio::io::AsyncReadExt;

    let mut kept = Vec::new();
    let _ = (&mut reader)
        .take(limit as u64)
        .read_to_end(&mut kept)
        .await;
    let _ = tokio::io::copy(&mut reader, &mut tokio::io::sink()).await;
    kept
}

enum HostCommandError {
    CouldNotStart,
    TimedOut,
}

/// Runs the host's own CLI with `args` for a hook in the sandbox: confined,
/// with the parent's API key and the run's API URL, a scratch home, and
/// nothing from the broker's own environment. Commands are serialized, and
/// both output streams are capped.
async fn run_host_command(
    broker: &HookBroker,
    config: &SecretScanConfig,
    args: &[&str],
    stdin: Option<Bytes>,
    restricted_scan: bool,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>), HostCommandError> {
    let _guard = broker.scan_lock.lock().await;
    let home = ScratchHome::create().map_err(|_| HostCommandError::CouldNotStart)?;
    let (program, command_args) = match &config.isolation {
        ScanIsolation::Confined(confinement) => confinement
            .wrap(args, &home.0)
            .map_err(|_| HostCommandError::CouldNotStart)?,
        #[cfg(test)]
        ScanIsolation::Unconfined { exe } => (
            exe.to_string_lossy().into_owned(),
            args.iter().map(|arg| (*arg).to_owned()).collect(),
        ),
    };
    let mut command = tokio::process::Command::new(program);
    command
        .args(command_args)
        .current_dir(&config.workdir)
        .env("HOME", &home.0)
        // The API this run uses, whether it came from the environment or was
        // built in, so the command never falls back to a different default.
        .env(
            crate::api::client::API_URL_ENV_VAR,
            crate::api::client::get_api_url(),
        )
        .env("TMPDIR", &home.0)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_CACHE_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .env("STASHBASE_API_KEY", &broker.api_key)
        // Keeps the command's telemetry off, like everything else in the session.
        .env("STASHBASE_SANDBOX", "1")
        // Calls the API directly instead of looping back into this broker.
        .env_remove(crate::api::dependencies::HOOK_MODE_ENV)
        .env_remove(crate::api::dependencies::HOOK_BROKER_URL_ENV)
        .env_remove(crate::api::dependencies::HOOK_BROKER_TOKEN_ENV)
        .env_remove(SCAN_BROKER_URL_ENV)
        .env_remove(AGENT_HOOK_URL_ENV)
        .stdin(if stdin.is_some() {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if restricted_scan {
        command.env(crate::models::scans::SCAN_RESTRICTED_ENV, "1");
    }

    let run = async move {
        use tokio::io::AsyncWriteExt;

        let mut child = command.spawn()?;
        if let (Some(input), Some(mut pipe)) = (stdin, child.stdin.take()) {
            // A command that exits without reading its input is not an error.
            let _ = pipe.write_all(&input).await;
        }
        let stdout = child.stdout.take().expect("stdout is piped");
        let stderr = child.stderr.take().expect("stderr is piped");
        let (stdout, stderr, status) = tokio::join!(
            read_capped(stdout, SECRET_SCAN_BODY_LIMIT),
            read_capped(stderr, SECRET_SCAN_BODY_LIMIT),
            child.wait(),
        );
        status.map(|status| (status, stdout, stderr))
    };
    // On timeout `run` is dropped with the child, which `kill_on_drop` ends.
    match tokio::time::timeout(config.timeout, run).await {
        Err(_) => Err(HostCommandError::TimedOut),
        Ok(Err(_)) => Err(HostCommandError::CouldNotStart),
        Ok(Ok(output)) => Ok(output),
    }
}

fn text_response(status: StatusCode, body: Vec<u8>) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(full_body(Bytes::from(body)))
        .unwrap()
}

/// A command killed before printing anything (e.g. by the confinement)
/// would otherwise leave an empty body.
fn failure_body(
    name: &str,
    exit: std::process::ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
) -> Vec<u8> {
    let mut body = stdout;
    body.extend_from_slice(&stderr);
    body.extend_from_slice(format!("\n{name} exited with {exit}\n").as_bytes());
    body.truncate(SECRET_SCAN_BODY_LIMIT);
    body
}

/// Runs the host's own `stashbase scan` for a sandboxed git hook. The hook
/// sends only the mode; what gets scanned, with which key and which config
/// options, is decided here.
async fn handle_secret_scan_hook(
    request: Request<Incoming>,
    mode: &str,
    state: &ProxyState,
    started: Instant,
) -> Response<ProxyBody> {
    let request_id = new_local_request_id();
    let Some((broker, scan)) = state
        .hook_broker
        .as_ref()
        .filter(|broker| broker.authorized(&request))
        .and_then(|broker| broker.secret_scan.as_ref().map(|scan| (broker, scan)))
    else {
        return proxy_error_response(
            StatusCode::FORBIDDEN,
            "proxy.secret_scan_not_allowed",
            "Secret scan hook is not enabled for this run; add \"secret_scan\" to allow_hooks",
        );
    };
    let mode = match mode {
        "/staged" => "staged",
        "/unpushed" => "unpushed",
        _ => {
            return proxy_error_response(
                StatusCode::NOT_FOUND,
                "proxy.secret_scan_unknown_mode",
                "Unknown scan mode; expected staged or unpushed",
            )
        }
    };

    let args = ["scan", mode, "--json", "--silent"];
    let response = match run_host_command(broker, scan, &args, None, true).await {
        Err(HostCommandError::TimedOut) => proxy_error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "proxy.secret_scan_timeout",
            "Secret scan did not finish in time",
        ),
        Err(HostCommandError::CouldNotStart) => proxy_error_response(
            StatusCode::BAD_GATEWAY,
            "proxy.secret_scan_failed",
            "Secret scan could not be started",
        ),
        Ok((exit, stdout, stderr)) => match exit.code() {
            Some(code @ (0 | 1)) => {
                let mut body = stdout;
                body.extend_from_slice(&stderr);
                body.truncate(SECRET_SCAN_BODY_LIMIT);
                let status = if code == 0 {
                    StatusCode::OK
                } else {
                    StatusCode::UNPROCESSABLE_ENTITY
                };
                text_response(status, body)
            }
            _ => text_response(
                StatusCode::BAD_GATEWAY,
                failure_body("stashbase scan", exit, stdout, stderr),
            ),
        },
    };
    state.record_audit_with_request(
        &request_id,
        "secret_scan_hook",
        None,
        Some(&Method::POST),
        None,
        Some(response.status()),
        Some(started.elapsed()),
    );
    response
}

/// Runs the host's own `stashbase agent hooks` for an agent hook in the
/// Docker sandbox, which has no Stashbase CLI. The body is the agent's hook
/// payload, passed through as the command's stdin; its stdout is the
/// agent's hook response.
async fn handle_agent_hook(
    request: Request<Incoming>,
    state: &ProxyState,
    started: Instant,
) -> Response<ProxyBody> {
    let request_id = new_local_request_id();
    let Some((broker, hook)) = state
        .hook_broker
        .as_ref()
        .filter(|broker| broker.dependency_check && broker.authorized(&request))
        .and_then(|broker| broker.agent_hook.as_ref().map(|hook| (broker, hook)))
    else {
        return proxy_error_response(
            StatusCode::FORBIDDEN,
            "proxy.agent_hook_not_allowed",
            "Agent hook is not enabled for this run; add \"dependency_check\" to allow_hooks",
        );
    };
    let payload = match http_body_util::Limited::new(request.into_body(), AGENT_HOOK_BODY_LIMIT)
        .collect()
        .await
    {
        Ok(body) => body.to_bytes(),
        Err(_) => {
            return proxy_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "proxy.agent_hook_payload_too_large",
                "Agent hook payload is too large",
            )
        }
    };

    let args = ["agent", "hooks"];
    let response = match run_host_command(broker, hook, &args, Some(payload), false).await {
        Err(HostCommandError::TimedOut) => proxy_error_response(
            StatusCode::GATEWAY_TIMEOUT,
            "proxy.agent_hook_timeout",
            "Dependency check did not finish in time",
        ),
        Err(HostCommandError::CouldNotStart) => proxy_error_response(
            StatusCode::BAD_GATEWAY,
            "proxy.agent_hook_failed",
            "Dependency check could not be started",
        ),
        Ok((exit, stdout, _)) if exit.success() => text_response(StatusCode::OK, stdout),
        Ok((exit, stdout, stderr)) => text_response(
            StatusCode::BAD_GATEWAY,
            failure_body("stashbase agent hooks", exit, stdout, stderr),
        ),
    };
    state.record_audit_with_request(
        &request_id,
        "dependency_agent_hook",
        None,
        Some(&Method::POST),
        None,
        Some(response.status()),
        Some(started.elapsed()),
    );
    response
}

/// Standard remote-proxy requests are built per request so a new connection
/// always observes the latest rotated token. Existing response streams retain
/// the client and session that opened them.
fn remote_forward_client(
    remote: &RemoteProxyConfig,
    remote_ca: Option<&reqwest::Certificate>,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(
            REQUEST_TIMEOUT_SECS.get().copied().unwrap_or(30),
        ))
        .read_timeout(Duration::from_secs(
            REQUEST_TIMEOUT_SECS.get().copied().unwrap_or(30),
        ))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(certificate) = remote_ca {
        builder = builder.add_root_certificate(certificate.clone());
    }
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::PROXY_AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", remote.token_for_new_connection()?))?,
    );
    Ok(builder
        .proxy(reqwest::Proxy::all(&remote.proxy_url)?.headers(headers))
        .build()?)
}

/// Establishes the remote side of a CONNECT tunnel before the child is told
/// that its local CONNECT succeeded. The session token stays in this handshake
/// and is never placed in the child environment.
async fn establish_remote_connect(
    authority: &str,
    remote: &RemoteProxyConfig,
) -> Result<Box<dyn AsyncStream>> {
    let token = remote.token_for_new_connection()?;
    let proxy = reqwest::Url::parse(&remote.proxy_url).context("invalid remote proxy URL")?;
    let timeout = Duration::from_secs(REQUEST_TIMEOUT_SECS.get().copied().unwrap_or(30));
    let mut upstream = tokio::time::timeout(timeout, connect_remote_proxy(&proxy))
        .await
        .context("Agent Proxy CONNECT setup timed out")??;
    tokio::time::timeout(timeout, async {
        upstream
            .write_all(
            format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Bearer {}\r\n\r\n",
                token
            )
            .as_bytes(),
            )
            .await?;
        read_connect_response(&mut upstream).await
    })
    .await
    .context("Agent Proxy CONNECT handshake timed out")??;
    Ok(upstream)
}

async fn read_connect_response(upstream: &mut (dyn AsyncStream + 'static)) -> Result<()> {
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while response.len() < 16 * 1024 {
        upstream.read_exact(&mut byte).await?;
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !response.starts_with(b"HTTP/1.1 200") && !response.starts_with(b"HTTP/1.0 200") {
        anyhow::bail!("Agent Proxy rejected CONNECT");
    }
    Ok(())
}

/// Bridges the already-established remote tunnel to the local child tunnel.
async fn tunnel_remote_connect(
    upgraded: hyper::upgrade::Upgraded,
    authority: String,
    mut upstream: Box<dyn AsyncStream>,
    state: ProxyState,
) -> Result<()> {
    let mut child = TokioIo::new(upgraded);
    let _ = copy_bidirectional(&mut child, &mut upstream).await;
    state.record_audit(
        "remote_connect_closed",
        Some(host_from_authority(&authority)),
        Some(&Method::CONNECT),
        None,
        None,
        None,
    );
    Ok(())
}

trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T> AsyncStream for T where T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

/// Opens the connection to the remote proxy itself. Standard forward proxies
/// can be served over either HTTP or HTTPS; CONNECT must use TLS for the latter
/// before its plaintext HTTP handshake is written.
async fn connect_remote_proxy(proxy: &reqwest::Url) -> Result<Box<dyn AsyncStream>> {
    let host = proxy.host_str().context("remote proxy URL has no host")?;
    let port = proxy
        .port_or_known_default()
        .context("remote proxy URL has no known port")?;
    let stream = TcpStream::connect(format!("{host}:{port}")).await?;
    match proxy.scheme() {
        "http" => Ok(Box::new(stream)),
        "https" => {
            let server_name = ServerName::try_from(host.to_owned())
                .context("remote proxy URL has an invalid TLS host")?;
            let config = ClientConfig::builder()
                .with_platform_verifier()?
                .with_no_client_auth();
            Ok(Box::new(
                TlsConnector::from(Arc::new(config))
                    .connect(server_name, stream)
                    .await?,
            ))
        }
        scheme => anyhow::bail!("remote proxy URL uses unsupported scheme: {scheme}"),
    }
}

/// Sends an intercepted WebSocket opening handshake to the remote proxy. The
/// remote service owns placeholder resolution; this relay retains only the
/// opaque session token and streams frames after the HTTP/1 upgrade.
async fn forward_remote_upgrade(
    mut request: Request<Incoming>,
    state: ProxyState,
    remote: RemoteProxyConfig,
    connect_authority: Option<String>,
    host: Option<String>,
    secret_name: Option<String>,
    started: Instant,
) -> Result<Response<ProxyBody>, Infallible> {
    // ForwardProxyTlsIntercept: the remote proxy handles TLS interception for
    // HTTPS. For plain-HTTP upgrades (ws://) the correct path is also a CONNECT
    // tunnel so the remote proxy can apply its own policy. Sending the upgrade
    // handshake directly to the proxy URL would bypass the CONNECT protocol and
    // be rejected by a standard forward proxy.
    if remote.protocol == RemoteProxyProtocol::ForwardProxyTlsIntercept {
        let authority = match upstream_authority(&request, connect_authority.as_deref()) {
            Ok(authority) => authority,
            Err(_) => {
                return Ok(proxy_error_response(
                    StatusCode::BAD_REQUEST,
                    "proxy.request_invalid",
                    "Unable to determine request URL",
                ));
            }
        };
        let upstream = match establish_remote_connect(&authority, &remote).await {
            Ok(upstream) => upstream,
            Err(error) => {
                debug!("remote proxy upgrade CONNECT setup failed: {error:#}");
                return Ok(upgrade_error_response(
                    &state,
                    host.as_deref(),
                    secret_name.as_deref(),
                    started,
                ));
            }
        };
        // A child speaks absolute-form to this local proxy, but after CONNECT
        // the remote side is an origin connection and requires origin-form.
        *request.uri_mut() = upgrade_origin_form_uri(&request);
        return tunnel_upgrade(request, upstream, state, host, secret_name, started).await;
    }

    let target = match request_url(&request, connect_authority.as_deref()) {
        Ok(target) => target
            .replacen("https://", "wss://", 1)
            .replacen("http://", "ws://", 1),
        Err(_) => {
            return Ok(proxy_error_response(
                StatusCode::BAD_REQUEST,
                "proxy.request_invalid",
                "Unable to determine request URL",
            ))
        }
    };
    let proxy = match reqwest::Url::parse(&remote.proxy_url) {
        Ok(proxy) => proxy,
        Err(_) => {
            return Ok(upgrade_error_response(
                &state,
                host.as_deref(),
                secret_name.as_deref(),
                started,
            ))
        }
    };
    let Some(proxy_host) = proxy.host_str().map(str::to_owned) else {
        return Ok(upgrade_error_response(
            &state,
            host.as_deref(),
            secret_name.as_deref(),
            started,
        ));
    };
    let Some(port) = proxy.port_or_known_default() else {
        return Ok(upgrade_error_response(
            &state,
            host.as_deref(),
            secret_name.as_deref(),
            started,
        ));
    };
    let stream = match TcpStream::connect(format!("{proxy_host}:{port}")).await {
        Ok(stream) => stream,
        Err(_) => {
            return Ok(upgrade_error_response(
                &state,
                host.as_deref(),
                secret_name.as_deref(),
                started,
            ))
        }
    };
    request.headers_mut().remove("x-stashbase-target");
    request.headers_mut().remove("x-stashbase-session");
    request.headers_mut().insert(
        "x-stashbase-target",
        HeaderValue::from_str(&target).unwrap(),
    );
    let token = match remote.token_for_new_connection() {
        Ok(token) => token,
        Err(_) => {
            return Ok(upgrade_error_response(
                &state,
                host.as_deref(),
                secret_name.as_deref(),
                started,
            ))
        }
    };
    let token = match HeaderValue::from_str(&token) {
        Ok(token) => token,
        Err(_) => {
            return Ok(upgrade_error_response(
                &state,
                host.as_deref(),
                secret_name.as_deref(),
                started,
            ))
        }
    };
    request.headers_mut().insert("x-stashbase-session", token);
    let proxy_host_header = match proxy_host_header(&proxy) {
        Ok(value) => value,
        Err(_) => {
            return Ok(upgrade_error_response(
                &state,
                host.as_deref(),
                secret_name.as_deref(),
                started,
            ))
        }
    };
    request
        .headers_mut()
        .insert(hyper::header::HOST, proxy_host_header);
    let proxy_path = match proxy.query() {
        Some(query) => format!("{}?{query}", proxy.path()),
        None => proxy.path().to_owned(),
    };
    *request.uri_mut() = proxy_path.parse().unwrap();
    if proxy.scheme() == "https" {
        let server_name = match ServerName::try_from(proxy_host.clone()) {
            Ok(value) => value,
            Err(_) => {
                return Ok(upgrade_error_response(
                    &state,
                    host.as_deref(),
                    secret_name.as_deref(),
                    started,
                ))
            }
        };
        let config = match ClientConfig::builder().with_platform_verifier() {
            Ok(value) => value.with_no_client_auth(),
            Err(_) => {
                return Ok(upgrade_error_response(
                    &state,
                    host.as_deref(),
                    secret_name.as_deref(),
                    started,
                ))
            }
        };
        let stream = match TlsConnector::from(Arc::new(config))
            .connect(server_name, stream)
            .await
        {
            Ok(value) => value,
            Err(_) => {
                return Ok(upgrade_error_response(
                    &state,
                    host.as_deref(),
                    secret_name.as_deref(),
                    started,
                ))
            }
        };
        return tunnel_upgrade(request, stream, state, host, secret_name, started).await;
    }
    tunnel_upgrade(request, stream, state, host, secret_name, started).await
}

fn is_upgrade_request(request: &Request<Incoming>) -> bool {
    request.headers().contains_key(hyper::header::UPGRADE)
}

/// For WebSockets and other HTTP/1 upgrades, make the upstream connection with
/// Hyper rather than Reqwest, then copy the two upgraded byte streams. The
/// request has already passed policy checks and placeholder replacement.
async fn forward_upgrade(
    request: Request<Incoming>,
    state: ProxyState,
    connect_authority: Option<String>,
    host: Option<String>,
    secret_name: Option<String>,
    started: Instant,
) -> Result<Response<ProxyBody>, Infallible> {
    let authority = match upstream_authority(&request, connect_authority.as_deref()) {
        Ok(authority) => authority,
        Err(_) => {
            return Ok(proxy_error_response(
                StatusCode::BAD_REQUEST,
                "proxy.request_invalid",
                "Unable to determine request URL",
            ));
        }
    };
    let (hostname, port) = match split_authority(&authority, connect_authority.is_some()) {
        Some(parts) => parts,
        None => {
            return Ok(proxy_error_response(
                StatusCode::BAD_REQUEST,
                "proxy.request_invalid",
                "Unable to determine request URL",
            ));
        }
    };
    let stream = match state.address_guard.connect(&hostname, port).await {
        Ok(stream) => stream,
        Err(error) => {
            if let Some(denied) = AddressDenied::find(&error) {
                return Ok(state.address_denied_response(
                    denied,
                    &new_local_request_id(),
                    host.as_deref(),
                    request.method(),
                    secret_name.as_deref(),
                    started,
                ));
            }
            return Ok(upgrade_error_response(
                &state,
                host.as_deref(),
                secret_name.as_deref(),
                started,
            ));
        }
    };

    if connect_authority.is_some() {
        let server_name = match ServerName::try_from(hostname.clone()) {
            Ok(name) => name,
            Err(_) => {
                return Ok(proxy_error_response(
                    StatusCode::BAD_REQUEST,
                    "proxy.request_invalid",
                    "Unable to determine request URL",
                ));
            }
        };
        let config = match ClientConfig::builder().with_platform_verifier() {
            Ok(config) => config.with_no_client_auth(),
            Err(_) => {
                return Ok(upgrade_error_response(
                    &state,
                    host.as_deref(),
                    secret_name.as_deref(),
                    started,
                ));
            }
        };
        let stream = match TlsConnector::from(Arc::new(config))
            .connect(server_name, stream)
            .await
        {
            Ok(stream) => stream,
            Err(_) => {
                return Ok(upgrade_error_response(
                    &state,
                    host.as_deref(),
                    secret_name.as_deref(),
                    started,
                ));
            }
        };
        return tunnel_upgrade(request, stream, state, host, secret_name, started).await;
    }

    tunnel_upgrade(request, stream, state, host, secret_name, started).await
}

async fn tunnel_upgrade<S>(
    mut request: Request<Incoming>,
    stream: S,
    state: ProxyState,
    host: Option<String>,
    secret_name: Option<String>,
    started: Instant,
) -> Result<Response<ProxyBody>, Infallible>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // `Proxy-Connection` is meaningful only between a client and its proxy.
    request.headers_mut().remove("proxy-connection");
    let method = request.method().clone();
    let redactor = state.redactor.clone();
    // Nothing is decoded here, so a response that may repeat the credential
    // has to come unencoded to be read.
    if redactor.is_some() && secret_name.is_some() {
        request.headers_mut().remove(hyper::header::ACCEPT_ENCODING);
    }
    let client_upgrade = hyper::upgrade::on(&mut request);
    let (mut sender, connection) = match client_http1::handshake(TokioIo::new(stream)).await {
        Ok(connection) => connection,
        Err(_) => {
            return Ok(upgrade_error_response(
                &state,
                host.as_deref(),
                secret_name.as_deref(),
                started,
            ));
        }
    };
    let connections = state.connections.clone();
    connections.track(tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    }));

    let mut upstream = match sender.send_request(request).await {
        Ok(response) => response,
        Err(_) => {
            return Ok(upgrade_error_response(
                &state,
                host.as_deref(),
                secret_name.as_deref(),
                started,
            ));
        }
    };
    let status = upstream.status();
    let mut headers = upstream.headers().clone();
    let redaction_audit = RedactionAudit {
        audit_log: state.audit_log.clone(),
        host: host.clone(),
        method,
        secret_name: secret_name.clone(),
        status,
        request_id: new_local_request_id(),
    };
    if let Some(redactor) = &redactor {
        if redact_headers(redactor, &mut headers) {
            redaction_audit.record();
        }
    }
    if status != StatusCode::SWITCHING_PROTOCOLS {
        // The server answered the request instead of switching protocols, so
        // this is an ordinary response.
        let encoded = body_is_encoded(&headers);
        if redactor.is_some() && encoded && secret_name.is_some() {
            state.record_audit(
                "credential_response_unreadable",
                host.as_deref(),
                None,
                secret_name.as_deref(),
                Some(StatusCode::BAD_GATEWAY),
                Some(started.elapsed()),
            );
            return Ok(proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "proxy.response_not_inspectable",
                RESPONSE_NOT_INSPECTABLE,
            ));
        }
        let redactor = redactor.filter(|_| !encoded);
        if redactor.is_some() {
            // Replacing a value changes the body's length.
            headers.remove(hyper::header::CONTENT_LENGTH);
        }
        state.record_audit(
            "upgrade_rejected",
            host.as_deref(),
            None,
            secret_name.as_deref(),
            Some(status),
            Some(started.elapsed()),
        );
        let body = redact_stream(
            upstream.into_body().into_data_stream(),
            redactor,
            redaction_audit,
        );
        let body = StreamBody::new(body.map(|chunk| {
            chunk
                .map(Frame::data)
                .map_err(|error| -> BoxError { Box::new(error) })
        }))
        .boxed_unsync();
        let mut response = Response::builder().status(status).body(body).unwrap();
        *response.headers_mut() = headers;
        return Ok(response);
    }

    let upstream_upgrade = hyper::upgrade::on(&mut upstream);
    let state_for_task = state.clone();
    let task = tokio::spawn(async move {
        let Ok(client) = client_upgrade.await else {
            return;
        };
        let Ok(upstream) = upstream_upgrade.await else {
            return;
        };
        let mut client = TokioIo::new(client);
        let mut upstream = TokioIo::new(upstream);
        let _ = copy_bidirectional(&mut client, &mut upstream).await;
        state_for_task.record_audit("upgrade_closed", None, None, None, None, None);
    });
    state.connections.track(task);
    state.record_audit(
        if secret_name.is_some() {
            "injected_upgrade"
        } else {
            "upgrade_tunneled"
        },
        host.as_deref(),
        None,
        secret_name.as_deref(),
        Some(status),
        Some(started.elapsed()),
    );
    let mut response = Response::builder()
        .status(status)
        .body(full_body(Bytes::new()))
        .unwrap();
    *response.headers_mut() = headers;
    Ok(response)
}

fn upgrade_error_response(
    state: &ProxyState,
    host: Option<&str>,
    secret_name: Option<&str>,
    started: Instant,
) -> Response<ProxyBody> {
    state.record_audit(
        "upgrade_failed",
        host,
        None,
        secret_name,
        Some(StatusCode::BAD_GATEWAY),
        Some(started.elapsed()),
    );
    proxy_error_response(
        StatusCode::BAD_GATEWAY,
        "proxy.upgrade_failed",
        "Unable to establish upgraded Agent Proxy connection",
    )
}

fn upstream_authority(
    request: &Request<Incoming>,
    connect_authority: Option<&str>,
) -> Result<String> {
    if let Some(authority) = connect_authority {
        return Ok(authority.to_owned());
    }
    if let Some(authority) = request.uri().authority() {
        return Ok(authority.to_string());
    }
    request
        .headers()
        .get("host")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .context("HTTP proxy request is missing a Host header")
}

/// Whether `authority` (from a Host header or request URI) names this proxy's
/// own listener.
/// An origin-form request (sent to the proxy directly, not through it)
/// naming an IP on the proxy's port: the proxy as the agent container sees
/// it, through Docker's port forwarding (e.g. `0.250.250.254` on OrbStack),
/// at an address that isn't the listener's own.
fn reached_through_forwarded_port(authority: &str, listen: std::net::SocketAddr) -> bool {
    split_authority(authority, false).is_some_and(|(host, port)| {
        port == listen.port() && host.parse::<std::net::IpAddr>().is_ok()
    })
}

fn authority_is_listener(authority: &str, listen: std::net::SocketAddr) -> bool {
    let Some((host, port)) = split_authority(authority, false) else {
        return false;
    };
    if port != listen.port() {
        return false;
    }
    let listen_ip = listen.ip();
    if host.eq_ignore_ascii_case("localhost") {
        return listen_ip.is_loopback() || listen_ip.is_unspecified();
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => {
            let ip = ip.to_canonical();
            ip == listen_ip
                || listen_ip.is_unspecified()
                || (ip.is_loopback() && listen_ip.is_loopback())
        }
        Err(_) => false,
    }
}

fn upgrade_origin_form_uri<B>(request: &Request<B>) -> hyper::Uri {
    request
        .uri()
        .path_and_query()
        .map(|path_and_query| path_and_query.as_str())
        .unwrap_or("/")
        .parse()
        .expect("a request URI path and query are always valid URI references")
}

/// Returns the authority understood by the remote proxy's HTTP listener.
/// Explicit non-default ports are part of the Host header's authority.
fn proxy_host_header(proxy: &reqwest::Url) -> Result<HeaderValue> {
    let host = proxy.host_str().context("remote proxy URL has no host")?;
    let authority = match proxy.port() {
        Some(port) if host.contains(':') && !host.starts_with('[') => {
            format!("[{host}]:{port}")
        }
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    HeaderValue::from_str(&authority).context("remote proxy URL has an invalid Host header")
}

fn split_authority(authority: &str, tls: bool) -> Option<(String, u16)> {
    if authority.starts_with('[') {
        let (host, port) = authority.rsplit_once("]:")?;
        return port
            .parse()
            .ok()
            .map(|port| (host.trim_start_matches('[').to_owned(), port));
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if let Ok(port) = port.parse() {
            return Some((host.to_owned(), port));
        }
    }
    Some((authority.to_owned(), if tls { 443 } else { 80 }))
}

fn request_url(request: &Request<Incoming>, connect_authority: Option<&str>) -> Result<String> {
    if let Some(authority) = connect_authority {
        let path = request
            .uri()
            .path_and_query()
            .map(|value| value.as_str())
            .unwrap_or("/");
        return Ok(format!("https://{authority}{path}"));
    }
    if request.uri().scheme().is_some() {
        return Ok(request.uri().to_string());
    }
    let host = request
        .headers()
        .get("host")
        .and_then(|value| value.to_str().ok())
        .context("HTTP proxy request is missing a Host header")?;
    let path = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    Ok(format!("http://{host}{path}"))
}

async fn serve_tls_connection(
    upgraded: hyper::upgrade::Upgraded,
    authority: String,
    state: ProxyState,
) -> Result<()> {
    let host = host_from_authority(&authority);
    let mut params = CertificateParams::new(vec![host.to_owned()])?;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    let leaf_key = KeyPair::generate()?;
    let leaf = params.signed_by(&leaf_key, &state.certificate_authority)?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )?;
    let handshake_started = Instant::now();
    let stream = match TlsAcceptor::from(Arc::new(config))
        .accept(TokioIo::new(upgraded))
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            // A client that rejects the temporary CA usually terminates here. The
            // TLS protocol does not reveal the exact client-side reason, so this
            // is intentionally phrased as a trust/handshake failure.
            state.record_audit(
                "tls_trust_failed",
                Some(host),
                Some(&Method::CONNECT),
                None,
                None,
                Some(handshake_started.elapsed()),
            );
            return Err(error.into());
        }
    };
    let service =
        service_fn(move |request| proxy_request(request, state.clone(), Some(authority.clone())));
    http1::Builder::new()
        .serve_connection(TokioIo::new(stream), service)
        // A CONNECT tunnel can contain a WebSocket upgrade (Codex uses WSS for
        // streaming), so preserve HTTP/1 upgrade support after TLS interception.
        .with_upgrades()
        .await
        .context("TLS proxy connection ended before the HTTP request completed")?;
    Ok(())
}

impl ProxyState {
    fn is_revoked(&self) -> bool {
        self.revocation_path
            .read()
            .ok()
            .and_then(|path| path.clone())
            .is_some_and(|path| crate::handlers::agent::sessions::is_local_session_revoked(&path))
    }

    /// Hosts the user allowed with `agent allow` since the run started.
    fn hosts_allowed_mid_run(&self) -> Vec<String> {
        self.revocation_path
            .read()
            .ok()
            .and_then(|path| path.clone())
            .map(|path| crate::handlers::agent::sessions::session_allowed_hosts(&path))
            .unwrap_or_default()
    }

    /// Exact names only: the list comes from hosts the agent asked for, so a
    /// name like `*.com` must not work as a pattern. Callers check
    /// `deny_hosts` first.
    fn host_allowed_mid_run(&self, host: &str) -> bool {
        self.hosts_allowed_mid_run()
            .iter()
            .any(|allowed| normalize_host(allowed) == normalize_host(host))
    }

    fn host_is_denied(&self, host: Option<&str>) -> bool {
        host.is_some_and(|host| policy_denies_host(&self.policy, host))
    }

    fn host_allowed_for_connect(&self, host: Option<&str>) -> bool {
        let Some(host) = host else {
            return !self.policy.strict_deny;
        };
        !policy_denies_host(&self.policy, host)
            && (!(self.policy.strict_deny || self.policy.egress_hosts_configured)
                || policy_allows_connect(&self.policy, host)
                || self.host_allowed_mid_run(host))
    }

    /// Whether HTTPS to `host` must be decrypted: a credential or MCP rule
    /// covers it. Egress rules are host-level, so they never need it.
    fn needs_interception(&self, host: &str) -> bool {
        let covers = |allowed: &String| host_matches(allowed, host);
        self.policy
            .secret_policies
            .values()
            .any(|secret_policy| match secret_policy {
                SecretHttpPolicy::LegacyHosts(hosts) => hosts.iter().any(covers),
                SecretHttpPolicy::Rules(rules) => {
                    rules.iter().any(|rule| rule.hosts.iter().any(covers))
                }
            })
            || self
                .policy
                .mcp_rules
                .iter()
                .any(|rule| rule.hosts.iter().any(covers))
    }

    fn host_allowed_for_ordinary_request(&self, host: Option<&str>) -> bool {
        let Some(host) = host else {
            return !self.policy.strict_deny;
        };
        !policy_denies_host(&self.policy, host)
            && (!(self.policy.strict_deny || self.policy.egress_hosts_configured)
                || policy_allows_egress(&self.policy, host)
                || self.host_allowed_mid_run(host))
    }

    /// The 403 for an allowed host that resolves to an address it may not
    /// lead to (see `address_guard`), recorded as `address_denied`.
    fn address_denied_response(
        &self,
        denied: &AddressDenied,
        request_id: &str,
        host: Option<&str>,
        method: &Method,
        secret_name: Option<&str>,
        started: Instant,
    ) -> Response<ProxyBody> {
        debug!("{denied}");
        self.record_audit_with_request(
            request_id,
            "address_denied",
            host,
            Some(method),
            secret_name,
            Some(StatusCode::FORBIDDEN),
            Some(started.elapsed()),
        );
        self.policy_denial_response(
            "proxy.address_not_allowed",
            &denied.to_string(),
            request_id,
            host,
        )
    }

    fn policy_denial_response(
        &self,
        code: &str,
        message: &str,
        id: &str,
        host: Option<&str>,
    ) -> Response<ProxyBody> {
        let session_id = self.audit_log.as_ref().map(ProxyAuditLog::session_id);
        let hint = match denial_hint(&self.policy, host) {
            // `agent allow` can lift only host blocks of local runs mid-run.
            POLICY_DENIAL_HINT if code == "proxy.host_not_allowed" && self.remote.is_none() => {
                HOST_DENIAL_HINT
            }
            hint => hint,
        };
        Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header(CONTENT_TYPE, "application/json")
            .body(full_body(Bytes::from(
                policy_denial_body(code, message, id, hint, session_id, host).to_string(),
            )))
            .unwrap()
    }

    fn record_audit(
        &self,
        action: &str,
        host: Option<&str>,
        method: Option<&Method>,
        secret_name: Option<&str>,
        status: Option<StatusCode>,
        duration: Option<Duration>,
    ) {
        if let Some(audit_log) = &self.audit_log {
            audit_log.record(action, host, method, secret_name, status, duration, None);
        }
    }

    fn record_audit_with_request(
        &self,
        request_id: &str,
        action: &str,
        host: Option<&str>,
        method: Option<&Method>,
        secret_name: Option<&str>,
        status: Option<StatusCode>,
        duration: Option<Duration>,
    ) {
        if let Some(audit_log) = &self.audit_log {
            audit_log.record(
                action,
                host,
                method,
                secret_name,
                status,
                duration,
                Some(request_id),
            );
        }
    }

    fn record_mcp_tool_with_request(
        &self,
        request_id: &str,
        action: &str,
        tool: Option<&str>,
        host: Option<&str>,
        path: Option<&str>,
        method: Option<&Method>,
        secret_name: Option<&str>,
        status: Option<StatusCode>,
        duration: Option<Duration>,
        reason: Option<&str>,
    ) {
        if let Some(audit_log) = &self.audit_log {
            audit_log.record_with_bytes(
                action,
                host,
                method,
                secret_name,
                status,
                duration,
                Some(request_id),
                None,
                None,
                path,
                None,
                tool,
                reason,
            );
        }
    }
}

pub(super) fn policy_allows_connect(policy: &ProxyPolicy, host: &str) -> bool {
    policy
        .secret_policies
        .values()
        .any(|secret_policy| match secret_policy {
            SecretHttpPolicy::LegacyHosts(hosts) => {
                hosts.iter().any(|allowed| host_matches(allowed, host))
            }
            SecretHttpPolicy::Rules(rules) => rules
                .iter()
                .any(|rule| rule.hosts.iter().any(|allowed| host_matches(allowed, host))),
        })
        || policy_allows_egress(policy, host)
}

fn policy_allows_egress(policy: &ProxyPolicy, host: &str) -> bool {
    policy
        .allowed_egress_hosts
        .iter()
        .any(|allowed| allowed == "*" || host_matches(allowed, host))
}

/// The path to check the MCP rules with. A server may treat `//mcp`, `/mcp/`,
/// `/%6dcp` or `/x/../mcp` as `/mcp`, so a path that isn't configured as
/// written is compared by what it can stand for: first with, then without its
/// case. A configured endpoint wins over a wildcard, and a longer wildcard over
/// a shorter one, so a broad rule never hides a narrower one. A path that
/// stands for no endpoint is returned unchanged.
fn mcp_endpoint_path(policy: &ProxyPolicy, host: Option<&str>, path: &str) -> String {
    let Some(host) = host else {
        return path.to_owned();
    };
    let (wildcards, endpoints): (Vec<_>, Vec<_>) = policy
        .mcp_rules
        .iter()
        .filter(|rule| rule.hosts.iter().any(|allowed| host_matches(allowed, host)))
        .flat_map(|rule| &rule.paths)
        .map(|pattern| pattern.trim())
        .partition(|pattern| pattern.ends_with('*'));
    let canonical = canonical_mcp_path(path);
    let endpoint = endpoints
        .iter()
        .find(|pattern| **pattern == path)
        .or_else(|| {
            endpoints
                .iter()
                .find(|pattern| canonical_mcp_path(pattern) == canonical)
        })
        .or_else(|| {
            endpoints.iter().find(|pattern| {
                canonical_mcp_path(pattern).to_lowercase() == canonical.to_lowercase()
            })
        });
    if let Some(endpoint) = endpoint {
        return (*endpoint).to_owned();
    }

    let mut prefixes = wildcards
        .iter()
        .filter_map(|pattern| pattern.strip_suffix('*'))
        .collect::<Vec<_>>();
    prefixes.sort_by_key(|prefix| std::cmp::Reverse(prefix.len()));
    let covers = |prefix: &str, ignore_case: bool| {
        // `/mcp/*` covers `/mcp/` as well, which is `/mcp` here.
        let mut folder = canonical_mcp_path(prefix);
        if prefix.ends_with('/') && !folder.ends_with('/') {
            folder.push('/');
        }
        let path = format!("{canonical}/");
        if ignore_case {
            path.to_lowercase().starts_with(&folder.to_lowercase())
        } else {
            path.starts_with(&folder)
        }
    };
    let written = prefixes.iter().find(|prefix| path.starts_with(**prefix));
    let stands_for = prefixes
        .iter()
        .find(|prefix| covers(prefix, false))
        .or_else(|| prefixes.iter().find(|prefix| covers(prefix, true)));
    match (written, stands_for) {
        (written, Some(prefix)) if written.is_none_or(|written| written.len() < prefix.len()) => {
            (*prefix).to_owned()
        }
        _ => path.to_owned(),
    }
}

/// `path` decoded, without empty and dot segments or `;` parameters.
fn canonical_mcp_path(path: &str) -> String {
    let decoded = percent_decode(path).replace('\\', "/");
    let mut segments = Vec::new();
    for segment in decoded.split('/') {
        match segment.split(';').next().unwrap_or_default() {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            name => segments.push(name),
        }
    }
    format!("/{}", segments.join("/"))
}

/// Whether `path`, once decoded, ends in a slash or a dot segment.
fn ends_in_folder(path: &str) -> bool {
    let decoded = percent_decode(path).replace('\\', "/");
    let last = decoded.rsplit('/').next().unwrap_or_default();
    matches!(last.split(';').next().unwrap_or_default(), "" | "." | "..")
}

/// Whether a deny rule's pattern covers any spelling of `path`. Unlike an
/// allow, a deny isn't given up for another endpoint that fits the path better.
fn mcp_deny_covers(pattern: &str, path: &str) -> bool {
    if path_matches(pattern, path) {
        return true;
    }
    let fold = |path: &str, folder: bool| {
        let mut path = canonical_mcp_path(path).to_lowercase();
        if folder && !path.ends_with('/') {
            path.push('/');
        }
        path
    };
    let pattern = pattern.trim();
    match pattern.strip_suffix('*') {
        Some(prefix) => {
            fold(path, ends_in_folder(path)).starts_with(&fold(prefix, prefix.ends_with('/')))
        }
        None => fold(pattern, false) == fold(path, false),
    }
}

/// The rules of the MCP endpoint `path` stands for; empty when it is not one.
fn matching_mcp_rules<'a>(
    policy: &'a ProxyPolicy,
    host: Option<&str>,
    path: &str,
) -> Vec<&'a AgentMcpRule> {
    let Some(host) = host else {
        return Vec::new();
    };
    let endpoint = mcp_endpoint_path(policy, Some(host), path);
    policy
        .mcp_rules
        .iter()
        .filter(|rule| {
            rule.hosts.iter().any(|allowed| host_matches(allowed, host))
                && rule.paths.iter().any(|pattern| {
                    path_matches(pattern, &endpoint)
                        || (rule.effect == AgentHttpRuleEffect::Deny
                            && mcp_deny_covers(pattern, path))
                })
        })
        .collect()
}

/// Whether an MCP message has a protocol key in another case, such as `Method`.
/// Some servers ignore case and would read it in place of the one checked here.
fn has_miscased_mcp_keys(message: &serde_json::Value) -> bool {
    let miscased = |value: Option<&serde_json::Value>, names: &[&str]| {
        value
            .and_then(serde_json::Value::as_object)
            .is_some_and(|object| {
                object.keys().any(|key| {
                    // `ſ` is an `s` to parsers that ignore case.
                    let folded = key.to_lowercase().replace('ſ', "s");
                    !names.contains(&key.as_str()) && names.contains(&folded.as_str())
                })
            })
    };
    miscased(Some(message), &["jsonrpc", "id", "method", "params"])
        || (message.get("method").and_then(serde_json::Value::as_str) == Some("tools/call")
            && miscased(message.get("params"), &["name", "arguments"]))
}

fn is_authorized_mcp_inspection(headers: &HeaderMap, expected_token: &str) -> bool {
    headers
        .get(MCP_INSPECTION_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == expected_token)
}

fn path_matches(pattern: &str, path: &str) -> bool {
    let pattern = pattern.trim();
    match pattern.strip_suffix('*') {
        Some(prefix) => path.starts_with(prefix),
        None => pattern == path,
    }
}

fn mcp_tool_name(bytes: &[u8]) -> Option<String> {
    let value = serde_json::from_slice::<serde_json::Value>(bytes).ok()?;
    (value.get("method")?.as_str()? == "tools/call")
        .then(|| value.pointer("/params/name")?.as_str().map(str::to_owned))
        .flatten()
}

/// Why a configured MCP endpoint refused a request: `message` goes to the
/// agent and `reason` is a short audit code. Both name field paths from the
/// profile, never request values.
#[derive(Debug, PartialEq, Eq)]
pub struct McpDenial {
    pub message: String,
    pub reason: String,
}

impl McpDenial {
    fn new(message: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            reason: reason.into(),
        }
    }

    /// Whether the profile decided this, rather than the request being malformed.
    fn is_policy(&self) -> bool {
        !matches!(
            self.reason.as_str(),
            "invalid_json"
                | "batch_request"
                | "duplicate_key"
                | "miscased_key"
                | "missing_tool_name"
                | "arguments_not_object"
        )
    }
}

pub(super) fn authorize_mcp_request(
    body: &[u8],
    policy: &ProxyPolicy,
    host: Option<&str>,
    path: &str,
) -> std::result::Result<(), McpDenial> {
    let rules = matching_mcp_rules(policy, host, path);
    if rules.is_empty() {
        return Ok(());
    }
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| McpDenial::new("MCP request body is not valid JSON", "invalid_json"))?;
    if value.is_array() {
        // The 2025-06-18 MCP revision removed JSON-RPC batching. Rejecting it
        // keeps every tools/call visible to the checks below.
        return Err(McpDenial::new(
            "MCP batch requests are not supported by the agent proxy",
            "batch_request",
        ));
    }
    if parse_json_with_unique_keys(body).is_none() {
        return Err(McpDenial::new(
            "MCP request body repeats an object key",
            "duplicate_key",
        ));
    }
    if has_miscased_mcp_keys(&value) {
        return Err(McpDenial::new(
            "MCP request body has a protocol key in the wrong case",
            "miscased_key",
        ));
    }
    let Some(method) = value.get("method").and_then(serde_json::Value::as_str) else {
        // JSON-RPC responses to server-initiated requests have no method. They
        // must pass through so MCP capabilities such as sampling and
        // elicitation can complete.
        return Ok(());
    };
    if method != "tools/call" {
        return Ok(());
    }
    let Some(tool) = value
        .get("params")
        .and_then(|params| params.get("name"))
        .and_then(serde_json::Value::as_str)
    else {
        return Err(McpDenial::new(
            "MCP tools/call is missing params.name",
            "missing_tool_name",
        ));
    };
    // Absent arguments are an empty object; any other non-object is unreadable,
    // so conditioned allow rules do not match and conditioned deny rules do.
    let empty = serde_json::Value::Object(Default::default());
    let arguments = match value.pointer("/params/arguments") {
        None => Some(&empty),
        Some(arguments) if arguments.is_object() => Some(arguments),
        Some(_) => None,
    };
    let not_object = || {
        McpDenial::new(
            "MCP tools/call arguments must be a JSON object",
            "arguments_not_object",
        )
    };
    let tool_matches = |rule: &AgentMcpRule| {
        rule.tools
            .iter()
            .any(|candidate_tool| candidate_tool == "*" || candidate_tool == tool)
    };
    if let Some(rule) = rules.iter().find(|rule| {
        rule.effect == AgentHttpRuleEffect::Deny
            && tool_matches(rule)
            && (arguments.is_none()
                || arguments.is_some_and(|arguments| {
                    first_unmet_condition(&rule.arguments, arguments).is_none()
                }))
    }) {
        if !rule.has_conditions() {
            return Err(McpDenial::new(
                "MCP tool is not allowed by the agent profile",
                "tool_denied",
            ));
        }
        if arguments.is_none() {
            return Err(not_object());
        }
        let fields = rule
            .arguments
            .keys()
            .map(|field| format!("arguments.{field}"))
            .collect::<Vec<_>>();
        return Err(McpDenial::new(
            format!(
                "MCP tool arguments are denied by the agent profile ({})",
                fields.join(", ")
            ),
            format!("deny_condition_matched:{}", fields.join(",")),
        ));
    }
    let allow_rules = rules
        .iter()
        .filter(|rule| rule.effect == AgentHttpRuleEffect::Allow && tool_matches(rule))
        .collect::<Vec<_>>();
    if allow_rules
        .iter()
        .any(|rule| unmet_mcp_argument(rule, arguments).is_none())
    {
        return Ok(());
    }
    match allow_rules
        .iter()
        .find_map(|rule| unmet_mcp_argument(rule, arguments))
    {
        Some(_) if arguments.is_none() => Err(not_object()),
        Some((field, "unlisted_field")) => Err(McpDenial::new(
            format!(
                "MCP tool arguments include a field the agent profile does not allow (arguments.{field})"
            ),
            format!("unlisted_field:arguments.{field}"),
        )),
        Some((field, _)) => Err(McpDenial::new(
            format!("MCP tool arguments are not allowed by the agent profile (arguments.{field})"),
            format!("allow_condition_failed:arguments.{field}"),
        )),
        None => Err(McpDenial::new(
            "MCP tool is not allowed by the agent profile",
            "tool_not_allowed",
        )),
    }
}

/// The first argument condition of `rule` that does not hold, or the first
/// field `allow_fields` does not list, with its reason code. `None` when the
/// rule has no conditions or all hold. Unreadable arguments meet nothing.
fn unmet_mcp_argument(
    rule: &AgentMcpRule,
    arguments: Option<&serde_json::Value>,
) -> Option<(String, &'static str)> {
    if !rule.has_conditions() {
        return None;
    }
    let Some(arguments) = arguments else {
        return Some(("arguments".to_owned(), "allow_condition_failed"));
    };
    if let Some(field) = first_unmet_condition(&rule.arguments, arguments) {
        return Some((field.to_owned(), "allow_condition_failed"));
    }
    let allow_fields = rule.allow_fields.as_deref()?;
    first_unlisted_field(&rule.arguments, allow_fields, arguments)
        .map(|field| (field, "unlisted_field"))
}

pub(super) fn filter_mcp_tools_list_response(
    body: &[u8],
    policy: &ProxyPolicy,
    host: Option<&str>,
    path: &str,
) -> Result<Bytes> {
    let mut value: serde_json::Value = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => return filter_mcp_tools_list_sse_response(body, policy, host, path),
    };
    let Some(tools) = value
        .get_mut("result")
        .and_then(|result| result.get_mut("tools"))
        .and_then(serde_json::Value::as_array_mut)
    else {
        return Ok(Bytes::copy_from_slice(body));
    };
    let rules = matching_mcp_rules(policy, host, path);
    tools.retain(|tool| {
        let Some(name) = tool.get("name").and_then(serde_json::Value::as_str) else {
            return false;
        };
        let allowed = rules.iter().any(|rule| {
            rule.effect == AgentHttpRuleEffect::Allow
                && rule
                    .tools
                    .iter()
                    .any(|candidate| candidate == "*" || candidate == name)
        });
        // A deny with argument conditions blocks only some calls, so the tool
        // stays listed.
        let denied = rules.iter().any(|rule| {
            rule.effect == AgentHttpRuleEffect::Deny
                && !rule.has_conditions()
                && rule
                    .tools
                    .iter()
                    .any(|candidate| candidate == "*" || candidate == name)
        });
        allowed && !denied
    });
    Ok(Bytes::from(serde_json::to_vec(&value)?))
}

fn filter_mcp_tools_list_sse_response(
    body: &[u8],
    policy: &ProxyPolicy,
    host: Option<&str>,
    path: &str,
) -> Result<Bytes> {
    let text = String::from_utf8_lossy(body);
    let mut output = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if let Some(data) = line.strip_prefix("data:") {
            let leading = &data[..data.len() - data.trim_start().len()];
            if let Ok(filtered) =
                filter_mcp_tools_list_response(data.trim_start().as_bytes(), policy, host, path)
            {
                output.push_str("data:");
                output.push_str(leading);
                output.push_str(&String::from_utf8_lossy(&filtered));
                if line.ends_with('\n') {
                    output.push('\n');
                }
                continue;
            }
        }
        output.push_str(line);
    }
    Ok(Bytes::from(output))
}

/// Body or argument conditions plus allowed fields, in a stable order, so
/// policies that differ only in their conditions get different fingerprints.
/// The absolute directory an extra path names from the current directory,
/// so the same relative entry run from two places fingerprints differently.
/// Falls back to the entry as written when it doesn't resolve (the run
/// itself then refuses it).
fn fingerprint_extra_path(path: &str) -> String {
    let home = directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf());
    let expanded = match (path.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => std::path::PathBuf::from(path),
    };
    std::env::current_dir()
        .and_then(|cwd| cwd.join(expanded).canonicalize())
        .map(|resolved| resolved.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_owned())
}

fn fingerprint_conditions(
    conditions: &std::collections::BTreeMap<String, crate::models::agent::AgentFieldCondition>,
    allow_fields: Option<&[String]>,
) -> String {
    let allow_fields = allow_fields.map(|fields| {
        let mut fields = fields.to_vec();
        fields.sort();
        fields
    });
    serde_json::to_string(&(conditions, allow_fields)).unwrap_or_default()
}

pub(super) fn policy_denies_host(policy: &ProxyPolicy, host: &str) -> bool {
    is_reserved_internal_host(host)
        || policy
            .denied_hosts
            .iter()
            .any(|denied| denied == "*" || host_matches(denied, host))
}

/// Hosts that only name things inside the proxy, such as the pseudo-endpoint
/// stdio servers' tool rules are compiled under. Never a real destination.
fn is_reserved_internal_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "stashbase.internal" || host.ends_with(".stashbase.internal")
}

/// A credential placeholder the request carries. `pending` is set when the
/// credential's rules have body conditions: the header is injected only after
/// the body has been read and the conditions hold.
struct CredentialMatch {
    secret_name: String,
    pending: Option<PendingCredential>,
}

struct PendingCredential {
    placeholder: String,
    header_name: HeaderName,
    value: HeaderValue,
}

/// Bodies larger than this cannot be evaluated against body conditions.
const BODY_CONDITION_MAX_BYTES: usize = 1024 * 1024;

fn header_str(headers: &hyper::HeaderMap, name: HeaderName) -> Option<&str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn replace_placeholder(
    request: &mut Request<Incoming>,
    state: &ProxyState,
    host: Option<&str>,
) -> std::result::Result<Option<CredentialMatch>, CredentialDenial> {
    for (placeholder, secret) in state.secrets.iter() {
        let injection = state
            .policy
            .secret_injections
            .get(placeholder)
            .cloned()
            .unwrap_or_else(SecretInjection::bearer);
        let Ok(header_name) = HeaderName::from_bytes(injection.header.as_bytes()) else {
            continue;
        };
        let expected = injection.value_template.replace("{value}", placeholder);
        let matches_placeholder = request
            .headers()
            .get(&header_name)
            .and_then(|value| value.to_str().ok())
            == Some(expected.as_str());
        if !matches_placeholder {
            continue;
        }

        let secret_name = secret_name_from_placeholder(placeholder);
        let secret_policy = state.policy.secret_policies.get(placeholder);
        let method = request.method().as_str();
        let path = request.uri().path();
        let body_dependent = host.is_some_and(|host| {
            secret_policy.is_some_and(|policy| secret_policy_needs_body(policy, host, method, path))
        });
        let needs_body = state.policy.strict_deny
            && body_dependent
            && state.remote.is_none()
            && !is_upgrade_request(request);
        if needs_body {
            let value = injection.value_template.replace("{value}", secret);
            let Ok(value) = HeaderValue::from_str(&value) else {
                return Ok(Some(CredentialMatch {
                    secret_name,
                    pending: None,
                }));
            };
            return Ok(Some(CredentialMatch {
                secret_name,
                pending: Some(PendingCredential {
                    placeholder: placeholder.clone(),
                    header_name,
                    value,
                }),
            }));
        }
        // The remote proxy reads the body and enforces body conditions itself.
        // Locally, refuse only what no body could allow.
        if state.policy.strict_deny && state.remote.is_some() && body_dependent {
            let possible = host.is_some_and(|host| {
                secret_policy
                    .is_some_and(|policy| could_allow_with_body(policy, host, method, path))
            });
            if !possible {
                return Err(CredentialDenial {
                    secret_name,
                    audit_action: credential_denial_action(&state.policy, placeholder),
                    detail: None,
                });
            }
        } else if state.policy.strict_deny {
            let authorization = secret_authorization(
                &state.policy,
                placeholder,
                host,
                request.method(),
                request.uri().path(),
                &RequestBody::NotRead,
            );
            if !authorization_allows(&authorization) {
                return Err(CredentialDenial {
                    secret_name,
                    audit_action: credential_denial_action(&state.policy, placeholder),
                    detail: authorization.and_then(|authorization| authorization.detail),
                });
            }
        }
        if state.remote.is_some() {
            return Ok(Some(CredentialMatch {
                secret_name,
                pending: None,
            }));
        }
        let value = injection.value_template.replace("{value}", secret);
        if let Ok(value) = HeaderValue::from_str(&value) {
            request.headers_mut().insert(header_name, value);
        }
        return Ok(Some(CredentialMatch {
            secret_name,
            pending: None,
        }));
    }

    Ok(None)
}

/// Internal-only detail for audit classification. The agent receives the same
/// generic credential-denied response for every variant.
struct CredentialDenial {
    secret_name: String,
    audit_action: &'static str,
    /// Field-only detail when body conditions decided, e.g. `rule 2: body.amount`.
    detail: Option<String>,
}

impl CredentialDenial {
    fn message(&self) -> String {
        match &self.detail {
            Some(detail) => {
                format!("The supplied credential is not allowed for this request ({detail}).")
            }
            None => "The supplied credential is not allowed for this request.".to_owned(),
        }
    }
}

/// The `hint` of 403s the profile decided, so an agent stops retrying or
/// working around the block. It deliberately doesn't name `stashbase agent
/// allow`: an agent that can write its own profile shouldn't be told how.
const POLICY_DENIAL_HINT: &str = "Blocked by the user's agent profile, not a network error. Ask the user to allow it; retrying will not help.";

/// The `hint` for a blocked host the user can allow while the agent runs.
const HOST_DENIAL_HINT: &str = "Blocked by the user's agent profile, not a network error. Ask the user to allow this host, and retry only after they say they have.";

/// The `hint` when the host is in `deny_hosts`, which the user chose to block.
const DENY_HOSTS_HINT: &str =
    "The user's agent profile explicitly blocks this host; don't try to reach it another way.";

/// A `deny_hosts` entry is a deliberate block, so its hint doesn't suggest
/// asking for it to be allowed.
fn denial_hint(policy: &ProxyPolicy, host: Option<&str>) -> &'static str {
    if host.is_some_and(|host| policy_denies_host(policy, host)) {
        DENY_HOSTS_HINT
    } else {
        POLICY_DENIAL_HINT
    }
}

fn host_denied_message(host: Option<&str>) -> String {
    match host {
        Some(host) => format!("Agent Proxy policy denied destination {host}"),
        None => "Agent Proxy policy denied destination".to_owned(),
    }
}

fn credential_denial_action(policy: &ProxyPolicy, placeholder: &str) -> &'static str {
    match policy.secret_policies.get(placeholder) {
        Some(SecretHttpPolicy::Rules(_)) => "credential_rule_denied",
        Some(SecretHttpPolicy::LegacyHosts(_)) | None => "host_denied",
    }
}

fn secret_authorization(
    policy: &ProxyPolicy,
    placeholder: &str,
    host: Option<&str>,
    method: &Method,
    path: &str,
    body: &RequestBody<'_>,
) -> Option<SecretAuthorization> {
    let host = host?;
    policy
        .secret_policies
        .get(placeholder)
        .map(|secret_policy| {
            authorize_secret_request(secret_policy, host, method.as_str(), path, body)
        })
}

fn authorization_allows(authorization: &Option<SecretAuthorization>) -> bool {
    authorization.as_ref().is_some_and(|authorization| {
        matches!(
            authorization.decision,
            SecretAuthorizationDecision::AllowedLegacyHost
                | SecretAuthorizationDecision::AllowedRule
        )
    })
}

#[cfg(test)]
fn secret_allows_request(
    policy: &ProxyPolicy,
    placeholder: &str,
    host: Option<&str>,
    method: &Method,
    path: &str,
) -> bool {
    authorization_allows(&secret_authorization(
        policy,
        placeholder,
        host,
        method,
        path,
        &RequestBody::NotRead,
    ))
}

/// Reject placeholder-shaped values that do not belong to this session instead
/// of forwarding them to an upstream service. This avoids accidental leakage of
/// a placeholder and makes stale profile bindings diagnosable from audit logs.
fn contains_unknown_placeholder(request: &Request<Incoming>, state: &ProxyState) -> bool {
    request.headers().values().any(|value| {
        let Ok(value) = value.to_str() else {
            return false;
        };
        let mut remaining = value;
        while let Some(index) = remaining.find("**STASHBASE_") {
            let candidate = &remaining[index..];
            let Some(end) = candidate[2..].find("**") else {
                return false;
            };
            let placeholder = &candidate[..end + 4];
            if !state.secrets.contains_key(placeholder) {
                return true;
            }
            remaining = &candidate[end + 4..];
        }
        if state.remote.is_some() {
            for candidate in value.match_indices("${") {
                let suffix = &value[candidate.0..];
                let Some(end) = suffix.find('}') else {
                    // An unclosed "${" is not a well-formed placeholder; skip it
                    // rather than treating it as an unknown credential. Headers
                    // can legitimately contain shell templates, JS interpolation
                    // strings, or other "${"-prefixed content without a closing
                    // brace, and rejecting them would produce a false-positive 403.
                    continue;
                };
                if !state.secrets.contains_key(&suffix[..=end]) {
                    return true;
                }
            }
        }
        false
    })
}

fn upstream_error_action(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "upstream_timeout"
    } else if error.is_connect() {
        "upstream_connection_failed"
    } else {
        "upstream_request_failed"
    }
}

/// Whether a request leaves this proxy unencrypted: not inside a CONNECT
/// tunnel, not an absolute `https://` URL, and not to a loopback address.
fn sends_in_plaintext(scheme: Option<&str>, in_tunnel: bool, host: Option<&str>) -> bool {
    if in_tunnel || scheme.is_some_and(|scheme| scheme.eq_ignore_ascii_case("https")) {
        return false;
    }
    !host.is_some_and(is_loopback_host)
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn request_host(request: &Request<Incoming>, connect_authority: Option<&str>) -> Option<String> {
    connect_authority
        .map(host_from_authority)
        .map(str::to_owned)
        // An IPv6 address keeps its URL brackets here.
        .or_else(|| {
            request
                .uri()
                .host()
                .map(|host| host.trim_matches(['[', ']']).to_owned())
        })
        .or_else(|| {
            request
                .headers()
                .get("host")
                .and_then(|value| value.to_str().ok())
                .map(host_from_authority)
                .map(str::to_owned)
        })
}

/// Whether the request itself (its Host header, or a full URL as its target)
/// names a host other than `host`, the one it is sent to. Ports don't count:
/// some clients leave them out.
fn names_another_host<B>(request: &Request<B>, host: Option<&str>) -> bool {
    let host = host.map(normalize_host);
    let differs = |name: &str| Some(normalize_host(name)) != host;
    request.uri().host().is_some_and(differs)
        || request
            .headers()
            .get_all(hyper::header::HOST)
            .iter()
            .any(|value| match value.to_str() {
                Ok(value) => differs(host_from_authority(value.trim())),
                Err(_) => true,
            })
}

fn host_from_authority(authority: &str) -> &str {
    if let Some(bracketed) = authority.strip_prefix('[') {
        if let Some((host, _)) = bracketed.split_once(']') {
            return host;
        }
    }
    authority
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(authority)
}

fn normalize_hosts(hosts: HashSet<String>) -> HashSet<String> {
    hosts
        .into_iter()
        .map(|host| normalize_host(&host))
        .collect()
}

fn normalize_injections(
    injections: HashMap<String, SecretInjection>,
    remote_placeholders: Option<&HashMap<String, String>>,
) -> Result<HashMap<String, SecretInjection>> {
    injections
        .into_iter()
        .map(|(name, injection)| {
            let header = HeaderName::from_bytes(injection.header.as_bytes())
                .with_context(|| format!("invalid credential header for secret '{name}'"))?;
            if !injection.value_template.contains("{value}") {
                anyhow::bail!(
                    "credential value template for binding '{name}' must contain '{{value}}'"
                );
            }
            let placeholder = remote_placeholders
                .and_then(|placeholders| placeholders.get(&name))
                .cloned()
                .unwrap_or_else(|| placeholder_for(&name));
            Ok((
                placeholder,
                SecretInjection {
                    header: header.as_str().to_owned(),
                    value_template: injection.value_template,
                },
            ))
        })
        .collect()
}

/// Proxy failures use the public API error envelope so a nested `stashbase`
/// command can report policy denials clearly instead of failing JSON parsing.
fn proxy_error_response(status: StatusCode, code: &str, message: &str) -> Response<ProxyBody> {
    proxy_error_response_with_id(status, code, message, None)
}

fn new_local_request_id() -> String {
    new_local_audit_event_id()
}

fn new_local_audit_event_id() -> String {
    format!("evt_{}", ShortUuid::generate())
}

fn proxy_error_response_with_id(
    status: StatusCode,
    code: &str,
    message: &str,
    id: Option<&str>,
) -> Response<ProxyBody> {
    let body = serde_json::json!({
        "error": {
            "code": code,
            "message": message,
            "id": id,
        }
    })
    .to_string();
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(full_body(Bytes::from(body)))
        .unwrap()
}

/// A 403 the profile decided: the API error envelope plus `hint`, and
/// `details` naming the session and host so the user can find the block.
fn policy_denial_body(
    code: &str,
    message: &str,
    id: &str,
    hint: &str,
    session_id: Option<&str>,
    host: Option<&str>,
) -> serde_json::Value {
    let mut details = serde_json::Map::new();
    if let Some(session_id) = session_id {
        details.insert("session_id".to_owned(), session_id.into());
    }
    if let Some(host) = host {
        details.insert("host".to_owned(), host.into());
    }
    serde_json::json!({
        "error": {
            "code": code,
            "message": message,
            "id": id,
            "hint": hint,
            "details": details,
        }
    })
}

fn full_body(body: Bytes) -> ProxyBody {
    Full::new(body)
        .map_err(|never| -> BoxError { match never {} })
        .boxed_unsync()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::agent::policy::evaluate_secret_authorization;
    use futures_util::{stream, StreamExt};
    use hyper::header::{AUTHORIZATION, HOST, LOCATION, TRANSFER_ENCODING};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::{mpsc, oneshot},
        time::{sleep, timeout},
    };

    async fn start_backend() -> (std::net::SocketAddr, oneshot::Receiver<Option<String>>) {
        start_backend_capturing(AUTHORIZATION).await
    }

    async fn start_backend_capturing(
        header_name: HeaderName,
    ) -> (std::net::SocketAddr, oneshot::Receiver<Option<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (authorization, receiver) = oneshot::channel();
        let authorization = Arc::new(std::sync::Mutex::new(Some(authorization)));
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(move |request: Request<Incoming>| {
                let authorization = authorization.clone();
                let header_name = header_name.clone();
                let value = request
                    .headers()
                    .get(&header_name)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                if let Some(sender) = authorization.lock().unwrap().take() {
                    let _ = sender.send(value);
                }
                async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                    )
                }
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        (address, receiver)
    }

    fn proxy_client(proxy: &Proxy) -> reqwest::Client {
        reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(&proxy.child_env()["HTTP_PROXY"]).unwrap())
            .build()
            .unwrap()
    }

    fn mcp_test_policy() -> ProxyPolicy {
        ProxyPolicy {
            secret_policies: HashMap::new(),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::new(),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: false,
            strict_deny: true,
            mcp_rules: vec![
                AgentMcpRule {
                    allow_fields: None,
                    effect: AgentHttpRuleEffect::Allow,
                    hosts: vec!["mcp.example.com".to_owned()],
                    paths: vec!["/mcp".to_owned()],
                    tools: vec!["*".to_owned()],
                    arguments: Default::default(),
                },
                AgentMcpRule {
                    allow_fields: None,
                    effect: AgentHttpRuleEffect::Deny,
                    hosts: vec!["mcp.example.com".to_owned()],
                    paths: vec!["/mcp".to_owned()],
                    tools: vec!["list_projects".to_owned()],
                    arguments: Default::default(),
                },
            ],
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        }
    }

    #[test]
    fn mcp_tools_list_hides_denied_tools_for_fresh_sessions() {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"tools": [
                {"name": "list_projects"},
                {"name": "list_project_labels"}
            ]}
        });
        let filtered = filter_mcp_tools_list_response(
            serde_json::to_string(&body).unwrap().as_bytes(),
            &mcp_test_policy(),
            Some("mcp.example.com"),
            "/mcp",
        )
        .unwrap();

        let value: serde_json::Value = serde_json::from_slice(&filtered).unwrap();
        let names = value["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["list_project_labels"]);
    }

    #[test]
    fn mcp_sse_tools_list_hides_denied_tools_for_fresh_sessions() {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"tools": [
                {"name": "list_projects"},
                {"name": "list_project_labels"}
            ]}
        });
        let sse = format!("event: message\ndata: {}\n\n", body);
        let filtered = filter_mcp_tools_list_response(
            sse.as_bytes(),
            &mcp_test_policy(),
            Some("mcp.example.com"),
            "/mcp",
        )
        .unwrap();

        let text = String::from_utf8(filtered.to_vec()).unwrap();
        assert!(!text.contains("list_projects"));
        assert!(text.contains("list_project_labels"));
    }

    #[tokio::test]
    async fn mcp_sse_tools_list_is_filtered_incrementally() {
        let first = Bytes::from(format!(
            "data: {}\n\n",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"tools": [
                    {"name": "list_projects"},
                    {"name": "list_project_labels"}
                ]}
            })
        ));
        let source = stream::iter([Ok::<_, reqwest::Error>(first)]).chain(stream::once(async {
            sleep(Duration::from_millis(200)).await;
            Ok(Bytes::from_static(b": keepalive\n\n"))
        }));
        let mut filtered = McpToolsListSseStream::new(
            source,
            mcp_test_policy(),
            Some("mcp.example.com".to_owned()),
            "/mcp".to_owned(),
        );

        let first = timeout(Duration::from_millis(100), filtered.next())
            .await
            .expect("the first filtered SSE event was buffered")
            .unwrap()
            .unwrap();
        let text = String::from_utf8(first.to_vec()).unwrap();
        assert!(!text.contains("list_projects"));
        assert!(text.contains("list_project_labels"));
        assert_eq!(
            filtered.next().await.unwrap().unwrap(),
            Bytes::from_static(b": keepalive\n\n")
        );
    }

    #[test]
    fn the_stdio_rule_host_is_never_a_destination() {
        let mut policy = ProxyPolicy::permissive();
        policy.allowed_egress_hosts = HashSet::from(["*".to_owned()]);
        for host in [
            crate::models::agent::STDIO_MCP_HOST,
            "STDIO.MCP.STASHBASE.INTERNAL.",
            "stashbase.internal",
        ] {
            assert!(policy_denies_host(&policy, host), "{host}");
        }
        assert!(!policy_denies_host(&policy, "stashbase.dev"));
        assert!(!policy_denies_host(&policy, "notstashbase.internal"));
    }

    #[test]
    fn mcp_inspection_requires_the_proxy_token() {
        let mut headers = HeaderMap::new();
        headers.insert(MCP_INSPECTION_HEADER, HeaderValue::from_static("1"));
        assert!(!is_authorized_mcp_inspection(&headers, "secret-token"));

        headers.insert(
            MCP_INSPECTION_HEADER,
            HeaderValue::from_static("secret-token"),
        );
        assert!(is_authorized_mcp_inspection(&headers, "secret-token"));
    }

    #[test]
    fn mcp_tools_call_allows_wildcard_tools_except_explicit_denials() {
        let allowed = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "list_project_labels", "arguments": {}}
        });
        let denied = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "list_projects", "arguments": {}}
        });
        let policy = mcp_test_policy();

        assert_eq!(
            authorize_mcp_request(
                serde_json::to_string(&allowed).unwrap().as_bytes(),
                &policy,
                Some("mcp.example.com"),
                "/mcp",
            ),
            Ok(())
        );
        assert_eq!(
            authorize_mcp_request(
                serde_json::to_string(&denied).unwrap().as_bytes(),
                &policy,
                Some("mcp.example.com"),
                "/mcp",
            ),
            Err(McpDenial::new(
                "MCP tool is not allowed by the agent profile",
                "tool_denied"
            ))
        );
    }

    fn mcp_argument_policy() -> ProxyPolicy {
        let rule = |effect, tools: &[&str], arguments: &str| AgentMcpRule {
            allow_fields: None,
            effect,
            hosts: vec!["mcp.example.com".to_owned()],
            paths: vec!["/mcp".to_owned()],
            tools: tools.iter().map(|tool| (*tool).to_owned()).collect(),
            arguments: toml::from_str::<crate::models::agent::AgentMcpToolRule>(&format!(
                "effect = \"allow\"\ntools = []\n{arguments}"
            ))
            .unwrap()
            .arguments,
        };
        let mut policy = mcp_test_policy();
        policy.mcp_rules = vec![
            rule(AgentHttpRuleEffect::Allow, &["search"], ""),
            rule(
                AgentHttpRuleEffect::Allow,
                &["send_message"],
                r#"arguments = { mode = "draft", to = ["support@acme.com", "ops@acme.com"] }"#,
            ),
            rule(
                AgentHttpRuleEffect::Deny,
                &["send_message"],
                r#"arguments = { priority = "urgent" }"#,
            ),
        ];
        policy
    }

    fn authorize_mcp_call(policy: &ProxyPolicy, body: &str) -> std::result::Result<(), String> {
        authorize_mcp_request(body.as_bytes(), policy, Some("mcp.example.com"), "/mcp")
            .map_err(|denial| denial.message)
    }

    fn tools_call(name: &str, arguments: serde_json::Value) -> String {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        })
        .to_string()
    }

    #[test]
    fn mcp_allow_fields_reject_unlisted_arguments() {
        let mut policy = mcp_test_policy();
        policy.mcp_rules = vec![AgentMcpRule {
            effect: AgentHttpRuleEffect::Allow,
            hosts: vec!["mcp.example.com".to_owned()],
            paths: vec!["/mcp".to_owned()],
            tools: vec!["send_message".to_owned()],
            arguments: toml::from_str(r#"to = ["support@acme.com"]"#).unwrap(),
            allow_fields: Some(vec!["subject".to_owned(), "text".to_owned()]),
        }];
        let call = |arguments| {
            authorize_mcp_request(
                tools_call("send_message", arguments).as_bytes(),
                &policy,
                Some("mcp.example.com"),
                "/mcp",
            )
        };
        assert!(call(serde_json::json!({"to": "support@acme.com", "subject": "Hi"})).is_ok());
        let denial =
            call(serde_json::json!({"to": "support@acme.com", "bcc": "x@evil.com"})).unwrap_err();
        assert_eq!(denial.reason, "unlisted_field:arguments.bcc");
        assert!(denial.message.contains("does not allow (arguments.bcc)"));
    }

    #[test]
    fn mcp_tools_call_is_allowed_only_when_argument_conditions_hold() {
        let policy = mcp_argument_policy();
        assert_eq!(
            authorize_mcp_call(
                &policy,
                &tools_call(
                    "send_message",
                    serde_json::json!({"mode": "draft", "to": ["support@acme.com"], "text": "hi"})
                )
            ),
            Ok(())
        );
        assert_eq!(
            authorize_mcp_call(
                &policy,
                &tools_call(
                    "send_message",
                    serde_json::json!({"mode": "send", "to": ["support@acme.com"]})
                )
            ),
            Err(
                "MCP tool arguments are not allowed by the agent profile (arguments.mode)"
                    .to_owned()
            )
        );
        assert_eq!(
            authorize_mcp_call(
                &policy,
                &tools_call(
                    "send_message",
                    serde_json::json!({"mode": "draft", "to": ["support@acme.com", "x@evil.com"]})
                )
            ),
            Err(
                "MCP tool arguments are not allowed by the agent profile (arguments.to)".to_owned()
            )
        );
        assert_eq!(
            authorize_mcp_call(
                &policy,
                &tools_call("search", serde_json::json!({"q": "x"}))
            ),
            Ok(())
        );
    }

    #[test]
    fn mcp_conditioned_deny_blocks_only_matching_calls() {
        let policy = mcp_argument_policy();
        let urgent = serde_json::json!({
            "mode": "draft",
            "to": ["ops@acme.com"],
            "priority": "urgent"
        });
        assert_eq!(
            authorize_mcp_call(&policy, &tools_call("send_message", urgent)),
            Err(
                "MCP tool arguments are denied by the agent profile (arguments.priority)"
                    .to_owned()
            )
        );
        let normal =
            serde_json::json!({"mode": "draft", "to": ["ops@acme.com"], "priority": "low"});
        assert_eq!(
            authorize_mcp_call(&policy, &tools_call("send_message", normal)),
            Ok(())
        );
    }

    #[test]
    fn mcp_unreadable_arguments_fail_closed() {
        let policy = mcp_argument_policy();
        assert_eq!(
            authorize_mcp_call(
                &policy,
                &tools_call("send_message", serde_json::json!("draft"))
            ),
            Err("MCP tools/call arguments must be a JSON object".to_owned()),
            "a conditioned deny matches when arguments are not an object"
        );
        let missing = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "send_message"}
        });
        assert_eq!(
            authorize_mcp_call(&policy, &missing.to_string()),
            Err(
                "MCP tool arguments are not allowed by the agent profile (arguments.mode)"
                    .to_owned()
            )
        );
        assert_eq!(
            authorize_mcp_call(&policy, &tools_call("search", serde_json::json!(["x"]))),
            Ok(()),
            "rules without conditions do not inspect arguments"
        );
    }

    #[test]
    fn mcp_unreadable_arguments_without_a_conditioned_deny_report_the_shape() {
        let mut policy = mcp_argument_policy();
        policy.mcp_rules.pop();
        assert_eq!(
            authorize_mcp_call(&policy, &tools_call("send_message", serde_json::json!(1))),
            Err("MCP tools/call arguments must be a JSON object".to_owned())
        );
    }

    #[test]
    fn mcp_denials_carry_an_audit_reason_without_values() {
        let policy = mcp_argument_policy();
        let reason = |body: String| {
            authorize_mcp_request(body.as_bytes(), &policy, Some("mcp.example.com"), "/mcp")
                .unwrap_err()
                .reason
        };
        assert_eq!(
            reason(tools_call(
                "send_message",
                serde_json::json!({"mode": "draft", "to": ["x@evil.com"]})
            )),
            "allow_condition_failed:arguments.to"
        );
        assert_eq!(
            reason(tools_call(
                "send_message",
                serde_json::json!({"mode": "draft", "to": ["ops@acme.com"], "priority": "urgent"})
            )),
            "deny_condition_matched:arguments.priority"
        );
        assert_eq!(
            reason(tools_call("send_message", serde_json::json!(1))),
            "arguments_not_object"
        );
        assert_eq!(
            reason(tools_call("delete_message", serde_json::json!({}))),
            "tool_not_allowed"
        );
        assert_eq!(
            reason(format!("[{}]", tools_call("search", serde_json::json!({})))),
            "batch_request"
        );
    }

    #[test]
    fn mcp_absent_condition_allows_creates_but_not_updates() {
        let mut policy = mcp_test_policy();
        policy.mcp_rules = vec![AgentMcpRule {
            allow_fields: None,
            effect: AgentHttpRuleEffect::Allow,
            hosts: vec!["mcp.example.com".to_owned()],
            paths: vec!["/mcp".to_owned()],
            tools: vec!["save_issue".to_owned()],
            arguments: toml::from_str::<crate::models::agent::AgentMcpToolRule>(
                "effect = \"allow\"\ntools = []\narguments = { id = { absent = true }, team = \"ENG\" }",
            )
            .unwrap()
            .arguments,
        }];
        assert_eq!(
            authorize_mcp_call(
                &policy,
                &tools_call(
                    "save_issue",
                    serde_json::json!({"team": "ENG", "title": "x"})
                )
            ),
            Ok(())
        );
        assert_eq!(
            authorize_mcp_call(
                &policy,
                &tools_call("save_issue", serde_json::json!({"team": "ENG", "id": null}))
            ),
            Ok(())
        );
        assert_eq!(
            authorize_mcp_call(
                &policy,
                &tools_call(
                    "save_issue",
                    serde_json::json!({"team": "ENG", "id": "ENG-1"})
                )
            ),
            Err(
                "MCP tool arguments are not allowed by the agent profile (arguments.id)".to_owned()
            )
        );
    }

    #[test]
    fn mcp_batches_and_duplicate_keys_are_rejected() {
        let policy = mcp_test_policy();
        let batch = format!("[{}]", tools_call("list_projects", serde_json::json!({})));
        assert_eq!(
            authorize_mcp_call(&policy, &batch),
            Err("MCP batch requests are not supported by the agent proxy".to_owned())
        );
        let duplicate = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_projects","name":"list_project_labels","arguments":{}}}"#;
        assert_eq!(
            authorize_mcp_call(&policy, duplicate),
            Err("MCP request body repeats an object key".to_owned())
        );
    }

    #[test]
    fn mcp_tools_list_keeps_tools_with_conditioned_denies() {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"tools": [
                {"name": "search"},
                {"name": "send_message"},
                {"name": "delete_message"}
            ]}
        });
        let filtered = filter_mcp_tools_list_response(
            body.to_string().as_bytes(),
            &mcp_argument_policy(),
            Some("mcp.example.com"),
            "/mcp",
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&filtered).unwrap();
        let names = value["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(names, vec!["search", "send_message"]);
    }

    #[test]
    fn mcp_tools_call_is_not_policy_checked_for_other_endpoints() {
        let request = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "list_projects", "arguments": {}}
        });

        assert_eq!(
            authorize_mcp_request(
                serde_json::to_string(&request).unwrap().as_bytes(),
                &mcp_test_policy(),
                Some("mcp.example.com"),
                "/other",
            ),
            Ok(())
        );
    }

    #[test]
    fn mcp_json_rpc_responses_are_allowed() {
        let responses = [
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"model": "example"}
            }),
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "error": {"code": -32601, "message": "Method not found"}
            }),
        ];

        for response in responses {
            assert_eq!(
                authorize_mcp_request(
                    serde_json::to_string(&response).unwrap().as_bytes(),
                    &mcp_test_policy(),
                    Some("mcp.example.com"),
                    "/mcp",
                ),
                Ok(())
            );
        }
    }

    #[test]
    fn remote_session_token_is_redacted_and_expires_for_new_connections() {
        let config = RemoteProxyConfig {
            proxy_url: "https://proxy.example".to_owned(),
            session: Arc::new(RwLock::new(RemoteProxySessionState {
                token: "do-not-log".to_owned(),
                expires_at: Utc::now() - chrono::Duration::seconds(1),
                last_rotation_error: Some("temporary control-plane failure".to_owned()),
            })),
            placeholders: HashMap::new(),
            child_env: HashMap::new(),
            protocol: RemoteProxyProtocol::ForwardProxyTlsIntercept,
            ca_file: None,
            routing: Arc::new(RwLock::new(RemoteRouting::full())),
        };

        assert!(!format!("{config:?}").contains("do-not-log"));
        assert!(config
            .token_for_new_connection()
            .unwrap_err()
            .to_string()
            .contains("temporary control-plane failure"));
    }

    #[test]
    fn custom_remote_placeholder_uses_the_configured_child_environment_name() {
        let placeholder = "sk-ant-api03-stashbase-placeholder";
        let binding_names =
            HashMap::from([(placeholder.to_owned(), "ANTHROPIC_API_KEY".to_owned())]);
        let child_env = HashMap::from([(
            "ANTHROPIC_API_KEY".to_owned(),
            vec!["ANTHROPIC_API_KEY".to_owned()],
        )]);

        assert_eq!(
            child_env_names_for_placeholder(placeholder, Some(&binding_names), &child_env),
            ["ANTHROPIC_API_KEY"]
        );
    }

    #[test]
    fn remote_proxy_host_header_uses_the_proxy_authority() {
        let proxy = reqwest::Url::parse("https://proxy.example:8443/v1/proxy").unwrap();

        assert_eq!(
            proxy_host_header(&proxy).unwrap(),
            HeaderValue::from_static("proxy.example:8443")
        );
    }

    #[test]
    fn remote_custom_header_injection_uses_its_remote_placeholder() {
        let injections = HashMap::from([(
            "ANTHROPIC_API_KEY".to_owned(),
            SecretInjection {
                header: "x-api-key".to_owned(),
                value_template: "{value}".to_owned(),
            },
        )]);
        let placeholders = HashMap::from([(
            "ANTHROPIC_API_KEY".to_owned(),
            "sk-ant-api03-stashbase-placeholder".to_owned(),
        )]);

        let normalized = normalize_injections(injections, Some(&placeholders)).unwrap();

        assert!(normalized.contains_key("sk-ant-api03-stashbase-placeholder"));
        assert!(!normalized.contains_key("**STASHBASE_ANTHROPIC_API_KEY**"));
    }

    #[test]
    fn remote_proxy_ca_cache_verifies_and_writes_the_session_certificate() {
        let directory =
            std::env::temp_dir().join(format!("stashbase-remote-ca-{}", Uuid::new_v4()));
        let (_, generated_path) = create_certificate_authority().unwrap();
        let pem = fs::read_to_string(&generated_path).unwrap();
        let certificate = crate::api::remote_proxy::RemoteProxyCa {
            key_id: "test-ca".to_owned(),
            sha256: format!("{:x}", Sha256::digest(pem.as_bytes())),
            pem: pem.clone(),
        };

        let path = provision_remote_proxy_ca_at(&directory, &certificate).unwrap();

        assert_eq!(path.file_name().unwrap(), "remote-proxy-test-ca.pem");
        assert_eq!(fs::read_to_string(&path).unwrap(), pem);
        assert!(!directory.join("proxy-ca.json").exists());

        let invalid = crate::api::remote_proxy::RemoteProxyCa {
            sha256: "0".repeat(64),
            ..certificate
        };
        assert!(provision_remote_proxy_ca_at(&directory, &invalid).is_err());
        assert!(remote_proxy_ca_path(&directory, "../unsafe").is_err());
        fs::remove_file(generated_path).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn authority_parser_handles_bracketed_ipv6() {
        assert_eq!(host_from_authority("[::1]:443"), "::1");
        assert_eq!(
            host_from_authority("api.example.com:443"),
            "api.example.com"
        );
    }

    #[test]
    fn remote_upgrade_uses_origin_form_after_connect() {
        let request = Request::builder()
            .uri("http://api.example.com/ws?stream=true")
            .body(())
            .unwrap();

        assert_eq!(
            upgrade_origin_form_uri(&request),
            "/ws?stream=true".parse::<hyper::Uri>().unwrap()
        );
    }

    #[tokio::test]
    async fn custom_remote_forward_uses_the_remote_proxy_host_header() {
        let (address, host) = start_backend_capturing(HOST).await;
        let remote = RemoteProxyConfig {
            proxy_url: format!("http://{address}/v1/agent-proxy/proxy"),
            session: Arc::new(RwLock::new(RemoteProxySessionState {
                token: "session-token".to_owned(),
                expires_at: Utc::now() + chrono::Duration::minutes(10),
                last_rotation_error: None,
            })),
            placeholders: HashMap::new(),
            child_env: HashMap::new(),
            protocol: RemoteProxyProtocol::Custom,
            ca_file: None,
            routing: Arc::new(RwLock::new(RemoteRouting::full())),
        };
        let proxy = Proxy::start_remote_with_port(remote, ProxyPolicy::permissive(), None, None)
            .await
            .unwrap();

        let response = proxy_client(&proxy)
            .get("http://original.example/path")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let expected_host = address.to_string();
        assert_eq!(host.await.unwrap().as_deref(), Some(expected_host.as_str()));
        proxy.stop().await;
    }

    #[tokio::test]
    async fn remote_custom_header_is_denied_before_reaching_the_remote_proxy() {
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let remote_address = remote_listener.local_addr().unwrap();
        let remote = RemoteProxyConfig {
            proxy_url: format!("http://{remote_address}/v1/agent-proxy/proxy"),
            session: Arc::new(RwLock::new(RemoteProxySessionState {
                token: "session-token".to_owned(),
                expires_at: Utc::now() + chrono::Duration::minutes(10),
                last_rotation_error: None,
            })),
            placeholders: HashMap::from([(
                "ANTHROPIC_API_KEY".to_owned(),
                "sk-ant-api03-stashbase-placeholder".to_owned(),
            )]),
            child_env: HashMap::new(),
            protocol: RemoteProxyProtocol::Custom,
            ca_file: None,
            routing: Arc::new(RwLock::new(RemoteRouting::full())),
        };
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "ANTHROPIC_API_KEY".to_owned(),
                SecretHttpPolicy::LegacyHosts(HashSet::from(["api.anthropic.com".to_owned()])),
            )]),
            secret_injections: HashMap::from([(
                "ANTHROPIC_API_KEY".to_owned(),
                SecretInjection {
                    header: "x-api-key".to_owned(),
                    value_template: "{value}".to_owned(),
                },
            )]),
            allowed_egress_hosts: HashSet::from(["*".to_owned()]),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: true,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };
        let proxy = Proxy::start_remote_with_port(remote, policy, None, None)
            .await
            .unwrap();

        let response = proxy_client(&proxy)
            .get("http://unapproved.example/test")
            .header("x-api-key", "sk-ant-api03-stashbase-placeholder")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = response.bytes().await.unwrap();
        let error: crate::models::api_client::ApiErrorResponse =
            serde_json::from_slice(&body).unwrap();
        assert_eq!(error.error.code, "proxy.credential_not_allowed");
        assert!(
            timeout(Duration::from_millis(100), remote_listener.accept())
                .await
                .is_err()
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn remote_relay_decision_matches_agent_explain_evaluator() {
        let rules = vec![
            AgentHttpRule {
                allow_fields: None,
                body: Default::default(),
                effect: AgentHttpRuleEffect::Allow,
                hosts: vec!["api.github.com".to_owned()],
                methods: vec!["GET".to_owned()],
                paths: vec!["/user".to_owned()],
            },
            AgentHttpRule {
                allow_fields: None,
                body: Default::default(),
                effect: AgentHttpRuleEffect::Deny,
                hosts: vec!["api.github.com".to_owned()],
                methods: vec!["DELETE".to_owned()],
                paths: vec!["*".to_owned()],
            },
        ];
        let explain_policy = SecretHttpPolicy::Rules(rules.clone());
        assert_eq!(
            evaluate_secret_authorization(&explain_policy, "api.github.com", "GET", "/user"),
            SecretAuthorizationDecision::AllowedRule
        );
        assert_eq!(
            evaluate_secret_authorization(&explain_policy, "api.github.com", "DELETE", "/user"),
            SecretAuthorizationDecision::DeniedRule
        );

        let (allowed_address, _authorization) = start_backend().await;
        let allowed_proxy = Proxy::start_remote_with_port(
            remote_test_config(allowed_address),
            remote_rule_policy(rules.clone()),
            None,
            None,
        )
        .await
        .unwrap();
        let allowed_response = proxy_client(&allowed_proxy)
            .get("http://api.github.com/user")
            .header(AUTHORIZATION, "Bearer ${STASHBASE_GITHUB_TOKEN}")
            .send()
            .await
            .unwrap();
        assert_eq!(allowed_response.status(), StatusCode::NO_CONTENT);
        allowed_proxy.stop().await;

        let denied_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let denied_proxy = Proxy::start_remote_with_port(
            remote_test_config(denied_listener.local_addr().unwrap()),
            remote_rule_policy(rules),
            None,
            None,
        )
        .await
        .unwrap();
        let denied_response = proxy_client(&denied_proxy)
            .delete("http://api.github.com/user")
            .header(AUTHORIZATION, "Bearer ${STASHBASE_GITHUB_TOKEN}")
            .send()
            .await
            .unwrap();
        assert_eq!(denied_response.status(), StatusCode::FORBIDDEN);
        assert!(
            timeout(Duration::from_millis(100), denied_listener.accept())
                .await
                .is_err()
        );
        denied_proxy.stop().await;
    }

    #[tokio::test]
    async fn remote_relay_leaves_body_conditions_to_the_remote_proxy() {
        let rules = vec![
            AgentHttpRule {
                allow_fields: Some(vec!["title".to_owned()]),
                body: toml::from_str(r#"labels = ["agent"]"#).unwrap(),
                effect: AgentHttpRuleEffect::Allow,
                hosts: vec!["api.github.com".to_owned()],
                methods: vec!["POST".to_owned()],
                paths: vec!["/repos/acme/widget/issues".to_owned()],
            },
            AgentHttpRule {
                allow_fields: None,
                body: Default::default(),
                effect: AgentHttpRuleEffect::Deny,
                hosts: vec!["api.github.com".to_owned()],
                methods: vec!["POST".to_owned()],
                paths: vec!["/repos/acme/private/issues".to_owned()],
            },
        ];
        let (address, _authorization) = start_backend().await;
        let proxy = Proxy::start_remote_with_port(
            remote_test_config(address),
            remote_rule_policy(rules),
            None,
            None,
        )
        .await
        .unwrap();
        let post = |path: &str| {
            proxy_client(&proxy)
                .post(format!("http://api.github.com{path}"))
                .header(AUTHORIZATION, "Bearer ${STASHBASE_GITHUB_TOKEN}")
                .header(CONTENT_TYPE, "application/json")
                .body(r#"{"title":"x","labels":["agent"]}"#)
                .send()
        };
        // Body-conditioned: forwarded for the remote proxy to decide.
        let forwarded = post("/repos/acme/widget/issues").await.unwrap();
        assert_eq!(forwarded.status(), StatusCode::NO_CONTENT);
        // Nothing allows this path, so the relay still refuses it locally.
        let denied = post("/repos/acme/private/issues").await.unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        proxy.stop().await;
    }

    fn remote_test_config(address: std::net::SocketAddr) -> RemoteProxyConfig {
        RemoteProxyConfig {
            proxy_url: format!("http://{address}/v1/agent-proxy/proxy"),
            session: Arc::new(RwLock::new(RemoteProxySessionState {
                token: "session-token".to_owned(),
                expires_at: Utc::now() + chrono::Duration::minutes(10),
                last_rotation_error: None,
            })),
            placeholders: HashMap::from([(
                "GITHUB_TOKEN".to_owned(),
                "${STASHBASE_GITHUB_TOKEN}".to_owned(),
            )]),
            child_env: HashMap::new(),
            protocol: RemoteProxyProtocol::Custom,
            ca_file: None,
            routing: Arc::new(RwLock::new(RemoteRouting::full())),
        }
    }

    fn remote_rule_policy(rules: Vec<AgentHttpRule>) -> ProxyPolicy {
        ProxyPolicy {
            secret_policies: HashMap::from([(
                "GITHUB_TOKEN".to_owned(),
                SecretHttpPolicy::Rules(rules),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::from(["*".to_owned()]),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: true,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        }
    }

    #[tokio::test]
    async fn https_remote_proxy_connection_starts_with_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (hello_sender, hello) = oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = [0; 3];
            stream.read_exact(&mut bytes).await.unwrap();
            let _ = hello_sender.send(bytes);
        });

        let proxy =
            reqwest::Url::parse(&format!("https://127.0.0.1:{}/proxy", address.port())).unwrap();
        let connect = tokio::spawn(async move { connect_remote_proxy(&proxy).await });

        assert_eq!(
            timeout(Duration::from_secs(1), hello)
                .await
                .unwrap()
                .unwrap()[0],
            0x16
        );
        assert!(connect.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn remote_connect_rejection_is_reported_before_a_child_tunnel_opens() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 512];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let remote = RemoteProxyConfig {
            proxy_url: format!("http://{address}"),
            session: Arc::new(RwLock::new(RemoteProxySessionState {
                token: "session-token".to_owned(),
                expires_at: Utc::now() + chrono::Duration::minutes(10),
                last_rotation_error: None,
            })),
            placeholders: HashMap::new(),
            child_env: HashMap::new(),
            protocol: RemoteProxyProtocol::ForwardProxyTlsIntercept,
            ca_file: None,
            routing: Arc::new(RwLock::new(RemoteRouting::full())),
        };

        let error = match establish_remote_connect("api.example.com:443", &remote).await {
            Ok(_) => panic!("rejected remote CONNECT should not open a tunnel"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("rejected CONNECT"));
    }

    fn credential_routing(hosts: &[&str]) -> Arc<RwLock<RemoteRouting>> {
        let hosts = hosts
            .iter()
            .map(|host| (*host).to_owned())
            .collect::<Vec<_>>();
        Arc::new(RwLock::new(
            RemoteRouting::resolve(Some(RemoteMode::Credential), Some(&hosts), [], true).unwrap(),
        ))
    }

    #[tokio::test]
    async fn credential_routing_sends_a_listed_host_through_the_remote_proxy() {
        let (remote_address, target) =
            start_backend_capturing(HeaderName::from_static("x-stashbase-target")).await;
        let mut remote = remote_test_config(remote_address);
        remote.routing = credential_routing(&["original.example"]);
        let proxy = Proxy::start_remote_with_port(remote, ProxyPolicy::permissive(), None, None)
            .await
            .unwrap();

        let response = proxy_client(&proxy)
            .get("http://original.example/path")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            target.await.unwrap().as_deref(),
            Some("http://original.example/path")
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn credential_routing_sends_an_unlisted_host_direct() {
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (destination, _) = start_backend().await;
        let mut remote = remote_test_config(remote_listener.local_addr().unwrap());
        remote.routing = credential_routing(&["original.example"]);
        let proxy = Proxy::start_remote_with_port(remote, ProxyPolicy::permissive(), None, None)
            .await
            .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{destination}/"))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert!(
            timeout(Duration::from_millis(100), remote_listener.accept())
                .await
                .is_err(),
            "a direct request must not reach the remote proxy"
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn a_credential_placeholder_is_refused_on_a_direct_host() {
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut remote = remote_test_config(remote_listener.local_addr().unwrap());
        remote.routing = credential_routing(&["api.github.com"]);
        let proxy = Proxy::start_remote_with_port(remote, ProxyPolicy::permissive(), None, None)
            .await
            .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{}/", destination.local_addr().unwrap()))
            .header(AUTHORIZATION, "Bearer ${STASHBASE_GITHUB_TOKEN}")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response
            .text()
            .await
            .unwrap()
            .contains("proxy.credential_host_not_routed"));
        assert!(
            timeout(Duration::from_millis(100), destination.accept())
                .await
                .is_err(),
            "the placeholder must never be forwarded to a direct destination"
        );
        assert!(
            timeout(Duration::from_millis(100), remote_listener.accept())
                .await
                .is_err()
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn credential_routing_opens_a_direct_connect_tunnel_without_the_remote_proxy() {
        // A forward-proxy session must not CONNECT through the remote proxy for
        // a host that credential routing sends direct.
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut remote = remote_test_config(remote_listener.local_addr().unwrap());
        remote.protocol = RemoteProxyProtocol::ForwardProxyTlsIntercept;
        let (_, ca_path) = create_certificate_authority().unwrap();
        remote.ca_file = Some(ca_path);
        remote.routing = credential_routing(&["api.github.com"]);
        let proxy = Proxy::start_remote_with_port(remote, ProxyPolicy::permissive(), None, None)
            .await
            .unwrap();
        let address = proxy.child_env()["HTTP_PROXY"]
            .trim_start_matches("http://")
            .to_owned();

        let mut stream = tokio::net::TcpStream::connect(&address).await.unwrap();
        stream
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut response = [0; 64];
        let read = timeout(Duration::from_secs(2), stream.read(&mut response))
            .await
            .unwrap()
            .unwrap();

        assert!(String::from_utf8_lossy(&response[..read]).starts_with("HTTP/1.1 200"));
        assert!(
            timeout(Duration::from_millis(100), remote_listener.accept())
                .await
                .is_err(),
            "a direct host must not open a CONNECT to the remote proxy"
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn credential_routing_trusts_both_the_local_and_remote_ca_in_forward_proxy_mode() {
        let remote_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut remote = remote_test_config(remote_listener.local_addr().unwrap());
        remote.protocol = RemoteProxyProtocol::ForwardProxyTlsIntercept;
        let (_, remote_ca_path) = create_certificate_authority().unwrap();
        remote.ca_file = Some(remote_ca_path.clone());
        remote.routing = credential_routing(&["api.github.com"]);
        let proxy = Proxy::start_remote_with_port(remote, ProxyPolicy::permissive(), None, None)
            .await
            .unwrap();

        let bundle = fs::read_to_string(&proxy.child_env()["SSL_CERT_FILE"]).unwrap();
        // Local CA, remote CA, then the OS roots for tunneled hosts.
        assert!(bundle.matches("BEGIN CERTIFICATE").count() > 2);
        assert!(bundle.contains(fs::read_to_string(&remote_ca_path).unwrap().trim()));
        proxy.stop().await;
        let _ = fs::remove_file(remote_ca_path);
    }

    #[test]
    fn creates_expected_placeholders() {
        assert_eq!(placeholder_for("GH_TOKEN"), "**STASHBASE_GH_TOKEN**");
    }

    #[tokio::test]
    async fn unclosed_dollar_brace_in_header_is_not_treated_as_unknown_placeholder() {
        // An unclosed "${" (shell template, JS interpolation, etc.) must not
        // produce a false-positive 403 proxy.placeholder_not_allowed response.
        // Use a real backend listener as the remote proxy so a 502 connection
        // error cannot mask a 403 that slips through the placeholder check.
        let (proxy_address, _) = start_backend().await;
        let remote = RemoteProxyConfig {
            proxy_url: format!("http://{proxy_address}"),
            session: Arc::new(RwLock::new(RemoteProxySessionState {
                token: "token".to_owned(),
                expires_at: Utc::now() + chrono::Duration::minutes(10),
                last_rotation_error: None,
            })),
            placeholders: HashMap::from([(
                "ANTHROPIC_API_KEY".to_owned(),
                "${STASHBASE_ANTHROPIC_API_KEY}".to_owned(),
            )]),
            child_env: HashMap::new(),
            protocol: RemoteProxyProtocol::Custom,
            ca_file: None,
            routing: Arc::new(RwLock::new(RemoteRouting::full())),
        };
        let proxy = Proxy::start_remote_with_port(remote, ProxyPolicy::permissive(), None, None)
            .await
            .unwrap();

        // Header contains "${" with no closing "}" — must pass through, not 403.
        let response = proxy_client(&proxy)
            .get("http://original.example/")
            .header("x-template", "Hello ${name")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        proxy.stop().await;
    }

    #[tokio::test]
    async fn the_proxy_refuses_stashbase_telemetry_even_when_egress_is_unrestricted() {
        // A permissive policy allows every host, so only the telemetry rule can
        // refuse this. It is the boundary an agent cannot switch off by
        // clearing STASHBASE_SANDBOX in its own environment.
        let api_host =
            crate::telemetry::send::destination_host().expect("the destination has a host");
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();

        let response = proxy_client(&proxy)
            .post(format!("http://{api_host}/v1/telemetry"))
            .body("{}")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = response.bytes().await.unwrap();
        let error: crate::models::api_client::ApiErrorResponse =
            serde_json::from_slice(&body).unwrap();
        assert_eq!(error.error.code, "proxy.telemetry_not_allowed");
        proxy.stop().await;
    }

    #[test]
    fn policy_denials_carry_a_hint_and_the_session_and_host() {
        let body = policy_denial_body(
            "proxy.host_not_allowed",
            &host_denied_message(Some("pypi.org")),
            "evt_1",
            POLICY_DENIAL_HINT,
            Some("ags_1"),
            Some("pypi.org"),
        );
        let error: crate::models::api_client::ApiErrorResponse =
            serde_json::from_value(body).unwrap();
        assert_eq!(error.error.code, "proxy.host_not_allowed");
        assert_eq!(
            error.error.message.as_deref(),
            Some("Agent Proxy policy denied destination pypi.org")
        );
        assert_eq!(error.error.hint.as_deref(), Some(POLICY_DENIAL_HINT));
        assert_eq!(
            error.error.details,
            Some(serde_json::json!({"session_id": "ags_1", "host": "pypi.org"}))
        );
        assert!(McpDenial::new(
            "MCP tool is not allowed by the agent profile",
            "tool_denied"
        )
        .is_policy());
        assert!(!McpDenial::new("MCP request body is not valid JSON", "invalid_json").is_policy());

        let mut policy = ProxyPolicy::permissive();
        policy.denied_hosts = HashSet::from(["evil.example.com".to_owned()]);
        assert_eq!(
            denial_hint(&policy, Some("evil.example.com")),
            DENY_HOSTS_HINT
        );
        assert_eq!(denial_hint(&policy, Some("pypi.org")), POLICY_DENIAL_HINT);
        assert_eq!(denial_hint(&policy, None), POLICY_DENIAL_HINT);
    }

    #[tokio::test]
    async fn proxy_errors_use_the_api_error_envelope() {
        let response = proxy_error_response(
            StatusCode::FORBIDDEN,
            "proxy.host_not_allowed",
            "Agent Proxy policy denied destination",
        );
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let error: crate::models::api_client::ApiErrorResponse =
            serde_json::from_slice(&body).unwrap();
        assert_eq!(error.error.code, "proxy.host_not_allowed");
        assert_eq!(
            error.error.message.as_deref(),
            Some("Agent Proxy policy denied destination")
        );
    }

    #[tokio::test]
    async fn proxy_errors_can_include_a_local_id() {
        let response = proxy_error_response_with_id(
            StatusCode::FORBIDDEN,
            "proxy.credential_not_allowed",
            "Credential is not authorized for this request.",
            Some("evt_test"),
        );
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["error"]["id"], "evt_test");
    }

    #[test]
    fn local_audit_event_ids_use_a_short_uuid() {
        let id = new_local_request_id();
        assert!(id.starts_with("evt_"));
        assert_eq!(id.len(), 26);
        assert!(!id.contains('-'));

        let id = new_local_audit_event_id();
        assert!(id.starts_with("evt_"));
        assert_eq!(id.len(), 26);
        assert!(!id.contains('-'));
    }

    #[tokio::test]
    async fn proxy_stop_closes_the_listener() {
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();
        let address: std::net::SocketAddr = proxy.child_env()["HTTP_PROXY"]
            .trim_start_matches("http://")
            .parse()
            .unwrap();

        assert!(tokio::net::TcpStream::connect(address).await.is_ok());
        proxy.stop().await;
        let mut closed = false;
        for _ in 0..10 {
            if tokio::net::TcpStream::connect(address).await.is_err() {
                closed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(closed, "proxy listener remained reachable after stop");
    }

    #[tokio::test]
    async fn revoked_proxy_rejects_requests_without_closing_the_listener() {
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();
        let address = proxy.child_env()["HTTP_PROXY"].trim_start_matches("http://");
        let marker =
            std::env::temp_dir().join(format!("stashbase-revoked-{}.json", Uuid::new_v4()));
        std::fs::write(
            &marker,
            r#"{"session_id":"ags_test","command":"agent","started_at":"","process_id":0,"process_started_at":"","revoked":false}"#,
        )
        .unwrap();
        proxy.set_revocation_path(marker.clone());

        let mut existing = tokio::net::TcpStream::connect(address).await.unwrap();
        sleep(Duration::from_millis(20)).await;
        std::fs::write(
            &marker,
            r#"{"session_id":"ags_test","command":"agent","started_at":"","process_id":0,"process_started_at":"","revoked":true}"#,
        )
        .unwrap();
        // The proxy drops the existing connection. Depending on timing the
        // peer sees that as a clean EOF or, on Windows, as a reset (WSAECONNRESET
        // 10054) — both mean the connection was closed.
        let mut closed = [0; 1];
        match timeout(Duration::from_secs(2), existing.read(&mut closed))
            .await
            .expect("existing connection was not closed after revocation")
        {
            Ok(count) => assert_eq!(count, 0, "existing connection received data"),
            Err(error) => assert!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ),
                "unexpected error reading the closed connection: {error}"
            ),
        }

        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .unwrap();
        let mut response = [0; 128];
        let count = stream.read(&mut response).await.unwrap();
        assert!(String::from_utf8_lossy(&response[..count]).starts_with("HTTP/1.1 502"));
        proxy.stop().await;
        std::fs::remove_file(marker).unwrap();
    }

    #[tokio::test]
    async fn proxy_uses_an_explicit_local_port() {
        let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = reservation.local_addr().unwrap().port();
        drop(reservation);

        let proxy =
            Proxy::start_with_port(HashMap::new(), ProxyPolicy::permissive(), None, Some(port))
                .await
                .unwrap();

        assert_eq!(
            proxy.child_env()["HTTP_PROXY"],
            format!("http://127.0.0.1:{port}")
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn proxy_binds_to_provided_host_instead_of_loopback() {
        // 0.0.0.0 is used here only to prove the parameter is honored
        // without depending on a real Docker network gateway in CI.
        let proxy = Proxy::start_with_hook_and_bind_host(
            HashMap::new(),
            ProxyPolicy::permissive(),
            None,
            None,
            None,
            "0.0.0.0",
        )
        .await
        .unwrap();

        assert!(proxy.child_env()["HTTP_PROXY"].starts_with("http://0.0.0.0:"));
        proxy.stop().await;
    }

    #[tokio::test]
    async fn proxy_rejects_port_zero_override() {
        let result =
            Proxy::start_with_port(HashMap::new(), ProxyPolicy::permissive(), None, Some(0)).await;
        let error = match result {
            Ok(_) => panic!("port zero should be rejected"),
            Err(error) => error,
        };

        assert!(error.to_string().contains("between 1 and 65535"));
    }

    #[test]
    fn audit_log_records_metadata_without_credential_values() {
        let path =
            std::env::temp_dir().join(format!("stashbase-audit-test-{}.jsonl", Uuid::new_v4()));
        let audit_log = ProxyAuditLog {
            session_id: "session".to_owned(),
            profile: "coding".to_owned(),
            policy_fingerprint: "policy-fingerprint".to_owned(),
            profile_provenance: None,
            config_env_names: Arc::new(Vec::new()),
            routing: None,
            binding_sources: Arc::new(HashMap::from([(
                "EXAMPLE_API_KEY".to_owned(),
                "personal_credential".to_owned(),
            )])),
            path: Arc::new(path.clone()),
            file: Arc::new(Mutex::new(
                OpenOptions::new()
                    .create_new(true)
                    .append(true)
                    .open(&path)
                    .unwrap(),
            )),
        };

        audit_log.record(
            "injected",
            Some("api.example.com"),
            Some(&Method::POST),
            Some("EXAMPLE_API_KEY"),
            Some(StatusCode::OK),
            Some(Duration::from_millis(12)),
            Some("evt_test"),
        );
        let filesystem_event_id = audit_log.record_filesystem_denied(".env", "read");

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("api.example.com"));
        assert!(content.contains("EXAMPLE_API_KEY"));
        assert!(content.contains("personal_credential"));
        assert!(content.contains("policy-fingerprint"));
        let filesystem_event = content
            .lines()
            .map(|line| serde_json::from_str::<ProxyAuditLogEvent>(line).unwrap())
            .find(|event| event.event_id == filesystem_event_id)
            .unwrap();
        assert_eq!(filesystem_event.action, "filesystem_denied");
        assert_eq!(filesystem_event.path.as_deref(), Some(".env"));
        assert_eq!(filesystem_event.operation.as_deref(), Some("read"));
        assert!(!content.contains("real-secret-value"));
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn audit_response_stream_records_actual_relayed_byte_counts() {
        let path =
            std::env::temp_dir().join(format!("stashbase-audit-test-{}.jsonl", Uuid::new_v4()));
        let audit_log = ProxyAuditLog {
            session_id: "session".to_owned(),
            profile: "coding".to_owned(),
            policy_fingerprint: "policy-fingerprint".to_owned(),
            profile_provenance: None,
            config_env_names: Arc::new(Vec::new()),
            routing: None,
            binding_sources: Arc::new(HashMap::new()),
            path: Arc::new(path.clone()),
            file: Arc::new(Mutex::new(
                OpenOptions::new()
                    .create_new(true)
                    .append(true)
                    .open(&path)
                    .unwrap(),
            )),
        };
        let request_bytes = Arc::new(AtomicU64::new(7));
        let mut response = AuditedResponseStream::new(
            stream::iter(vec![Ok::<_, reqwest::Error>(Bytes::from_static(b"hello"))]),
            request_bytes,
            Some(audit_log),
            "evt_test".to_owned(),
            "injected",
            Some("api.example.com".to_owned()),
            Some("/mcp".to_owned()),
            Method::POST,
            Some("EXAMPLE_API_KEY".to_owned()),
            Some("list_issues".to_owned()),
            StatusCode::OK,
            Instant::now(),
        );

        assert_eq!(
            response
                .next()
                .await
                .unwrap()
                .unwrap()
                .data_ref()
                .unwrap()
                .len(),
            5
        );
        assert!(response.next().await.is_none());
        drop(response);

        let event: ProxyAuditLogEvent =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(event.request_bytes, Some(7));
        assert_eq!(event.response_bytes, Some(5));
        assert_eq!(event.path.as_deref(), Some("/mcp"));
        assert_eq!(event.mcp_tool.as_deref(), Some("list_issues"));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn audit_log_records_the_routing_mode_and_each_events_route() {
        let path =
            std::env::temp_dir().join(format!("stashbase-audit-test-{}.jsonl", Uuid::new_v4()));
        let audit_log = ProxyAuditLog {
            session_id: "session".to_owned(),
            profile: "coding".to_owned(),
            policy_fingerprint: "policy-fingerprint".to_owned(),
            profile_provenance: None,
            config_env_names: Arc::new(Vec::new()),
            binding_sources: Arc::new(HashMap::new()),
            routing: Some(credential_routing(&["api.github.com"])),
            path: Arc::new(path.clone()),
            file: Arc::new(Mutex::new(
                OpenOptions::new()
                    .create_new(true)
                    .append(true)
                    .open(&path)
                    .unwrap(),
            )),
        };

        audit_log.record("session_started", None, None, None, None, None, None);
        for host in ["api.github.com", "example.com"] {
            audit_log.record(
                "forwarded",
                Some(host),
                Some(&Method::GET),
                None,
                None,
                None,
                None,
            );
        }

        let events = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<ProxyAuditLogEvent>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events[0].routing_mode.as_deref(), Some("credential"));
        assert_eq!(events[0].route, None);
        assert_eq!(events[1].routing_mode, None);
        assert_eq!(events[1].route.as_deref(), Some("remote"));
        assert_eq!(events[2].route.as_deref(), Some("direct"));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn audit_log_records_profile_provenance_only_at_session_start() {
        let path =
            std::env::temp_dir().join(format!("stashbase-audit-test-{}.jsonl", Uuid::new_v4()));
        let audit_log = ProxyAuditLog {
            session_id: "session".to_owned(),
            profile: "coding".to_owned(),
            policy_fingerprint: "policy-fingerprint".to_owned(),
            profile_provenance: Some(ProfileAuditProvenance {
                source: "./.stashbase/agents/coding.toml".to_owned(),
                modified_at: "2026-08-12T00:00:00+00:00".to_owned(),
                sha256: "profile-file-sha256".to_owned(),
            }),
            config_env_names: Arc::new(vec!["NODE_ENV".to_owned(), "PORT".to_owned()]),
            binding_sources: Arc::new(HashMap::new()),
            routing: None,
            path: Arc::new(path.clone()),
            file: Arc::new(Mutex::new(
                OpenOptions::new()
                    .create_new(true)
                    .append(true)
                    .open(&path)
                    .unwrap(),
            )),
        };

        audit_log.record("session_started", None, None, None, None, None, None);
        audit_log.record(
            "forwarded",
            Some("api.github.com"),
            Some(&Method::GET),
            None,
            None,
            None,
            Some("evt_test"),
        );

        let events = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<ProxyAuditLogEvent>(line).unwrap())
            .collect::<Vec<_>>();
        assert!(events[0].event_id.starts_with("evt_"));
        assert_eq!(events[1].event_id, "evt_test");
        assert_eq!(
            events[0].profile_source.as_deref(),
            Some("./.stashbase/agents/coding.toml")
        );
        assert_eq!(
            events[0].profile_file_sha256.as_deref(),
            Some("profile-file-sha256")
        );
        assert_eq!(
            events[0].config_env_names,
            Some(vec!["NODE_ENV".to_owned(), "PORT".to_owned()])
        );
        assert!(events[1].profile_source.is_none());
        assert!(events[1].profile_file_modified_at.is_none());
        assert!(events[1].profile_file_sha256.is_none());
        assert!(events[1].config_env_names.is_none());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn audit_log_pruning_reserves_a_slot_for_the_new_session() {
        let directory =
            std::env::temp_dir().join(format!("stashbase-audit-test-{}", Uuid::new_v4()));
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("unrelated.txt"), "keep me").unwrap();
        for index in 0..AUDIT_LOG_MAX_FILES {
            fs::write(directory.join(format!("agent-{index}.jsonl")), "{}").unwrap();
        }

        prune_proxy_audit_logs(&directory).unwrap();

        let retained = fs::read_dir(&directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("agent-"))
            .count();
        assert_eq!(retained, AUDIT_LOG_MAX_FILES - 1);
        assert!(directory.join("unrelated.txt").exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn audit_log_filters_match_only_the_requested_metadata() {
        let event = ProxyAuditLogEvent {
            timestamp: "2026-01-01T00:00:00Z".to_owned(),
            session_id: "session-1".to_owned(),
            profile: "coding".to_owned(),
            policy_fingerprint: "policy-fingerprint".to_owned(),
            event_id: "evt_test".to_owned(),
            profile_source: None,
            profile_file_modified_at: None,
            profile_file_sha256: None,
            config_env_names: None,
            routing_mode: None,
            route: None,
            action: "injected".to_owned(),
            destination_host: Some("api.github.com".to_owned()),
            path: None,
            operation: None,
            mcp_tool: None,
            method: Some("POST".to_owned()),
            binding_name: Some("GH_TOKEN".to_owned()),
            binding_source: None,
            response_status: Some(200),
            duration_ms: Some(42),
            request_bytes: Some(10),
            response_bytes: Some(20),
            reason: None,
        };

        assert!(ProxyAuditLogFilter {
            profile: Some("coding".to_owned()),
            action: Some("injected".to_owned()),
            host: Some("api.github.com".to_owned()),
            session: Some("session-1".to_owned()),
            id: Some("evt_test".to_owned()),
            ..Default::default()
        }
        .matches(&event));
        assert!(!ProxyAuditLogFilter {
            host: Some("example.com".to_owned()),
            ..Default::default()
        }
        .matches(&event));
        let mut denied = event.clone();
        denied.reason = Some("allow_condition_failed:arguments.team".to_owned());
        for (filter, expected) in [
            ("allow_condition_failed", true),
            ("allow_condition_failed:arguments.team", true),
            ("allow_condition_failed:arguments", false),
            ("allow_condition", false),
            ("tool_denied", false),
        ] {
            let filter = ProxyAuditLogFilter {
                reason: Some(filter.to_owned()),
                ..Default::default()
            };
            assert_eq!(filter.matches(&denied), expected, "{filter:?}");
        }
        assert!(!ProxyAuditLogFilter {
            reason: Some("tool_denied".to_owned()),
            ..Default::default()
        }
        .matches(&event));
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["event_id"], "evt_test");
        assert!(json.get("id").is_none());
    }

    #[test]
    fn strict_policy_only_allows_secret_hosts_during_connect() {
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "**STASHBASE_GH_TOKEN**".to_owned(),
                SecretHttpPolicy::LegacyHosts(normalize_hosts(HashSet::from([
                    "API.GITHUB.COM.".to_owned()
                ]))),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::new(),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: false,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };

        assert!(policy_allows_connect(&policy, "api.github.com"));
        assert!(!policy_allows_egress(&policy, "api.github.com"));
        assert!(!policy_allows_connect(&policy, "example.com"));
    }

    #[test]
    fn policy_supports_subdomain_wildcards_without_matching_the_apex() {
        assert!(host_matches("*.githubcopilot.com", "api.githubcopilot.com"));
        assert!(!host_matches("*.githubcopilot.com", "githubcopilot.com"));
        assert!(!host_matches(
            "*.githubcopilot.com",
            "evilgithubcopilot.com"
        ));
    }

    #[test]
    fn an_ipv4_address_in_egress_hosts_allows_only_that_address() {
        let mut policy = ProxyPolicy::permissive();
        policy.egress_hosts_configured = true;
        policy.allowed_egress_hosts = HashSet::from(["192.168.1.50".to_owned()]);

        let host = host_from_authority("192.168.1.50:8080");
        assert!(policy_allows_connect(&policy, host));
        assert!(policy_allows_egress(&policy, host));
        for other in ["192.168.1.5", "192.168.1.51", "192.168.1.50.example.com"] {
            assert!(!policy_allows_connect(&policy, other), "{other}");
            assert!(!policy_allows_egress(&policy, other), "{other}");
        }
    }

    #[test]
    fn ipv6_addresses_match_in_any_spelling() {
        for host in ["fd12::1", "FD12:0:0::1", "[fd12::1]"] {
            assert!(host_matches("fd12::1", host), "{host}");
            assert!(host_matches(host, "fd12::1"), "{host}");
        }
        assert!(!host_matches("fd12::1", "fd12::11"));
        // The same machine as the IPv4 address, so `deny_hosts` must cover it.
        assert!(host_matches("10.0.0.5", "::ffff:10.0.0.5"));
        assert!(host_matches("10.0.0.5", "::ffff:a00:5"));
    }

    /// HTTPS to a secret's IPv6 host: the client must accept the temporary
    /// certificate, and only a request with the secret goes on to the server.
    #[tokio::test]
    async fn https_to_an_ipv6_secret_host_is_intercepted() {
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            eprintln!("skipped: no IPv6 loopback");
            return;
        };
        let address = listener.local_addr().unwrap();
        // Nothing listens there, so a request let through ends in a 502.
        drop(listener);
        let mut policy = ProxyPolicy::permissive();
        policy.egress_hosts_configured = true;
        policy.strict_deny = true;
        policy.secret_policies.insert(
            "TOKEN".to_owned(),
            SecretHttpPolicy::LegacyHosts(HashSet::from(["0:0::1".to_owned()])),
        );
        let proxy = Proxy::start(
            HashMap::from([("TOKEN".to_owned(), "real-token".to_owned())]),
            policy,
            None,
        )
        .await
        .unwrap();
        let bundle = fs::read(&proxy.child_env()["SSL_CERT_FILE"]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(CertificateDer::pem_slice_iter(&bundle).flatten());
        let connector = TlsConnector::from(Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        for (header, expected) in [
            ("", "403"),
            ("Authorization: Bearer **STASHBASE_TOKEN**\r\n", "502"),
        ] {
            let (stream, status) = raw_connect(&proxy, &address.to_string()).await;
            assert!(status.contains("200"), "{status}");
            let mut stream = connector
                .connect(ServerName::try_from("::1").unwrap(), stream)
                .await
                .expect("the certificate must be valid for the IPv6 address");
            let request = format!("GET / HTTP/1.1\r\nHost: {address}\r\n{header}\r\n");
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = [0; 512];
            let read = timeout(Duration::from_secs(5), stream.read(&mut response))
                .await
                .unwrap()
                .unwrap();
            let response = String::from_utf8_lossy(&response[..read]).into_owned();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {expected}")),
                "{response}"
            );
        }
        proxy.stop().await;
    }

    /// Plain HTTP and a tunnel to a server on `::1`.
    #[tokio::test]
    async fn an_ipv6_address_is_reached_only_when_allowed() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            eprintln!("skipped: no IPv6 loopback");
            return;
        };
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let service = service_fn(|_: Request<Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
            }
        });
        for (egress, denied, expected) in [
            ("0:0::1", None, "200"),
            ("fd12::1", None, "403"),
            ("*", Some("0:0::1"), "403"),
        ] {
            let mut policy = ProxyPolicy::permissive();
            policy.egress_hosts_configured = true;
            policy.allowed_egress_hosts = HashSet::from([egress.to_owned()]);
            policy.denied_hosts = denied.into_iter().map(str::to_owned).collect();
            let proxy = Proxy::start(HashMap::new(), policy, None).await.unwrap();
            let (_, status) = raw_connect(&proxy, &address.to_string()).await;
            assert!(status.contains(expected), "CONNECT {egress}: {status}");
            let response = proxy_client(&proxy)
                .get(format!("http://{address}/"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_str(), expected, "GET {egress}");
            proxy.stop().await;
        }
    }

    fn rule(effect: AgentHttpRuleEffect, methods: &[&str], paths: &[&str]) -> AgentHttpRule {
        AgentHttpRule {
            allow_fields: None,
            body: Default::default(),
            effect,
            hosts: vec!["api.github.com".to_owned()],
            methods: methods.iter().map(|method| (*method).to_owned()).collect(),
            paths: paths.iter().map(|path| (*path).to_owned()).collect(),
        }
    }

    #[test]
    fn fingerprint_uses_resolved_workspace_extra_paths() {
        use crate::models::agent::{WorkspaceExtraPath, WorkspaceExtraPathEntry};
        let with = |entry: WorkspaceExtraPath| {
            let mut policy = ProxyPolicy::permissive();
            policy.workspace_extra_paths = vec![entry];
            policy.fingerprint()
        };
        let parent = std::env::current_dir()
            .unwrap()
            .join("..")
            .canonicalize()
            .unwrap();
        let relative = with(WorkspaceExtraPath::Path("..".to_owned()));
        assert_eq!(
            relative,
            with(WorkspaceExtraPath::Path(
                parent.to_string_lossy().into_owned()
            ))
        );
        assert_ne!(relative, ProxyPolicy::permissive().fingerprint());
        assert_ne!(
            relative,
            with(WorkspaceExtraPath::Detailed(WorkspaceExtraPathEntry {
                path: "..".to_owned(),
                read_only: true,
            }))
        );
    }

    fn rule_policy(rules: Vec<AgentHttpRule>) -> ProxyPolicy {
        ProxyPolicy {
            secret_policies: HashMap::from([(
                "**STASHBASE_GH_TOKEN**".to_owned(),
                SecretHttpPolicy::Rules(rules),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::new(),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: false,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        }
    }

    #[test]
    fn policy_fingerprint_is_stable_for_equivalent_normalized_rules() {
        let left = rule_policy(vec![
            rule(
                AgentHttpRuleEffect::Allow,
                &["get", "POST"],
                &["/repos/*", "/user"],
            ),
            rule(AgentHttpRuleEffect::Deny, &["DELETE"], &["*"]),
        ]);
        let right = rule_policy(vec![
            rule(AgentHttpRuleEffect::Deny, &["delete"], &["*"]),
            rule(
                AgentHttpRuleEffect::Allow,
                &["POST", "GET"],
                &["/user", "/repos/*"],
            ),
        ]);

        assert_eq!(left.fingerprint(), right.fingerprint());
        assert_eq!(left.fingerprint().len(), 64);
    }

    #[test]
    fn policy_fingerprint_changes_with_body_and_argument_conditions() {
        let base = rule(
            AgentHttpRuleEffect::Allow,
            &["POST"],
            &["/repos/*/*/issues"],
        );
        let with = |body: &str, allow_fields: Option<&[&str]>| {
            rule_policy(vec![AgentHttpRule {
                body: toml::from_str(body).unwrap(),
                allow_fields: allow_fields
                    .map(|fields| fields.iter().map(|field| (*field).to_owned()).collect()),
                ..base.clone()
            }])
            .fingerprint()
        };
        let plain = rule_policy(vec![base.clone()]).fingerprint();
        let labeled = with(r#"labels = ["agent"]"#, None);
        assert_ne!(plain, labeled);
        assert_ne!(labeled, with(r#"labels = ["urgent"]"#, None));
        assert_ne!(labeled, with(r#"labels = ["agent"]"#, Some(&["title"])));
        assert_ne!(
            with(r#"labels = ["agent"]"#, Some(&[])),
            with(r#"labels = ["agent"]"#, None)
        );
        assert_eq!(
            with(r#"labels = ["agent"]"#, Some(&["title", "body"])),
            with(r#"labels = ["agent"]"#, Some(&["body", "title"]))
        );

        let mcp = |allow_fields: Option<Vec<String>>| {
            let mut policy = rule_policy(Vec::new());
            policy.mcp_rules = vec![AgentMcpRule {
                effect: AgentHttpRuleEffect::Allow,
                hosts: vec!["mcp.example.com".to_owned()],
                paths: vec!["/mcp".to_owned()],
                tools: vec!["save_issue".to_owned()],
                arguments: toml::from_str(r#"team = "ENG""#).unwrap(),
                allow_fields,
            }];
            policy.fingerprint()
        };
        assert_ne!(mcp(None), mcp(Some(vec!["title".to_owned()])));
    }

    #[test]
    fn policy_fingerprint_includes_normalized_mcp_rules() {
        let mut left = rule_policy(Vec::new());
        left.mcp_rules = vec![AgentMcpRule {
            allow_fields: None,
            effect: AgentHttpRuleEffect::Allow,
            hosts: vec!["MCP.EXAMPLE.COM".to_owned(), "other.example.com".to_owned()],
            paths: vec!["/second".to_owned(), "/mcp".to_owned()],
            tools: vec!["write".to_owned(), "read".to_owned()],
            arguments: Default::default(),
        }];
        let mut equivalent = rule_policy(Vec::new());
        equivalent.mcp_rules = vec![AgentMcpRule {
            allow_fields: None,
            effect: AgentHttpRuleEffect::Allow,
            hosts: vec!["other.example.com".to_owned(), "mcp.example.com".to_owned()],
            paths: vec!["/mcp".to_owned(), "/second".to_owned()],
            tools: vec!["read".to_owned(), "write".to_owned()],
            arguments: Default::default(),
        }];
        let mut different = equivalent.clone();
        different.mcp_rules[0].tools = vec!["read".to_owned()];

        assert_eq!(left.fingerprint(), equivalent.fingerprint());
        assert_ne!(left.fingerprint(), different.fingerprint());
    }

    #[test]
    fn policy_fingerprint_changes_with_sandbox_backend_and_settings() {
        // The sandbox backend and its Docker-specific settings are part of
        // the effective enforcement, not just the egress/secret policy —
        // an audit record must be able to distinguish a native run from a
        // Docker one, or one custom image from another, by fingerprint
        // alone.
        let native = rule_policy(Vec::new());
        let mut docker = native.clone();
        docker.backend = SandboxBackend::Docker;
        assert_ne!(native.fingerprint(), docker.fingerprint());

        let mut docker_image_a = docker.clone();
        docker_image_a.sandbox_image = Some("myorg/a:latest".to_owned());
        let mut docker_image_b = docker.clone();
        docker_image_b.sandbox_image = Some("myorg/b:latest".to_owned());
        assert_ne!(docker.fingerprint(), docker_image_a.fingerprint());
        assert_ne!(docker_image_a.fingerprint(), docker_image_b.fingerprint());

        let mut docker_dockerfile = docker.clone();
        docker_dockerfile.sandbox_dockerfile = Some("./custom.Dockerfile".to_owned());
        assert_ne!(docker.fingerprint(), docker_dockerfile.fingerprint());

        let mut docker_memory = docker.clone();
        docker_memory.sandbox_memory = Some("2g".to_owned());
        assert_ne!(docker.fingerprint(), docker_memory.fingerprint());
        let mut docker_worktree = docker.clone();
        docker_worktree.worktree = true;
        assert_ne!(docker.fingerprint(), docker_worktree.fingerprint());
        // Which worktree a run resumes is where it works, not what it may
        // do: the same policy either way.
        let mut resumed = docker_worktree.clone();
        resumed.worktree_resume = Some("amber-river-storm".to_owned());
        assert_eq!(docker_worktree.fingerprint(), resumed.fingerprint());
        assert_eq!(docker.worktree_request(), None);
        assert_eq!(
            docker_worktree.worktree_request(),
            Some(super::super::worktree::WorktreeRequest::New)
        );
        assert_eq!(
            resumed.worktree_request(),
            Some(super::super::worktree::WorktreeRequest::Resume(
                "amber-river-storm".to_owned()
            ))
        );

        let mut docker_cpus = docker.clone();
        docker_cpus.sandbox_cpus = Some("1.5".to_owned());
        assert_ne!(docker.fingerprint(), docker_cpus.fingerprint());

        let mut docker_isolated = docker.clone();
        docker_isolated.sandbox_isolated_paths = vec!["node_modules".to_owned()];
        assert_ne!(docker.fingerprint(), docker_isolated.fingerprint());
    }

    #[test]
    fn http_rules_allow_a_matching_request() {
        let policy = rule_policy(vec![rule(
            AgentHttpRuleEffect::Allow,
            &["get"],
            &["/repos/*"],
        )]);
        assert!(secret_allows_request(
            &policy,
            "**STASHBASE_GH_TOKEN**",
            Some("api.github.com"),
            &Method::GET,
            "/repos/acme/cli"
        ));
    }

    #[test]
    fn http_rules_default_deny_unmatched_routes_and_methods() {
        let policy = rule_policy(vec![rule(
            AgentHttpRuleEffect::Allow,
            &["GET"],
            &["/repos/*"],
        )]);
        assert!(!secret_allows_request(
            &policy,
            "**STASHBASE_GH_TOKEN**",
            Some("api.github.com"),
            &Method::GET,
            "/user"
        ));
        assert!(!secret_allows_request(
            &policy,
            "**STASHBASE_GH_TOKEN**",
            Some("api.github.com"),
            &Method::POST,
            "/repos/acme/cli"
        ));
    }

    #[test]
    fn http_rule_deny_overrides_allow_and_normalizes_dot_segments() {
        let policy = rule_policy(vec![
            rule(AgentHttpRuleEffect::Allow, &["GET"], &["/repos/*"]),
            rule(AgentHttpRuleEffect::Deny, &["GET"], &["/repos/private/*"]),
        ]);
        assert!(!secret_allows_request(
            &policy,
            "**STASHBASE_GH_TOKEN**",
            Some("api.github.com"),
            &Method::GET,
            "/repos/public/../private/repo"
        ));
    }

    #[test]
    fn audits_rule_denials_without_exposing_rule_details() {
        let policy = rule_policy(vec![rule(
            AgentHttpRuleEffect::Allow,
            &["GET"],
            &["/repos/*"],
        )]);
        assert_eq!(
            credential_denial_action(&policy, "**STASHBASE_GH_TOKEN**"),
            "credential_rule_denied"
        );
    }

    #[test]
    fn legacy_hosts_are_used_when_no_http_rules_exist() {
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "**STASHBASE_GH_TOKEN**".to_owned(),
                SecretHttpPolicy::LegacyHosts(HashSet::from(["api.github.com".to_owned()])),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::new(),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: false,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };
        assert!(secret_allows_request(
            &policy,
            "**STASHBASE_GH_TOKEN**",
            Some("api.github.com"),
            &Method::DELETE,
            "/anything"
        ));
    }

    #[tokio::test]
    async fn dependency_hook_broker_is_opt_in_and_route_scoped() {
        let enabled = Proxy::start_with_hook(
            HashMap::new(),
            ProxyPolicy::permissive(),
            None,
            None,
            Some(HookBrokerConfig {
                api_key: "parent-api-key".to_owned(),
                dependency_check: true,
                secret_scan: None,
                agent_hook: None,
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            enabled.child_env()[crate::api::dependencies::HOOK_MODE_ENV],
            "broker"
        );
        assert!(
            enabled.child_env()[crate::api::dependencies::HOOK_BROKER_URL_ENV]
                .ends_with(DEPENDENCY_HOOK_PATH)
        );
        assert!(!enabled.child_env().contains_key("STASHBASE_API_KEY"));
        assert!(!enabled.child_env()[crate::api::dependencies::HOOK_BROKER_TOKEN_ENV].is_empty());
        enabled.stop().await;

        let disabled =
            Proxy::start_with_hook(HashMap::new(), ProxyPolicy::permissive(), None, None, None)
                .await
                .unwrap();
        assert_eq!(
            disabled.child_env()[crate::api::dependencies::HOOK_MODE_ENV],
            "disabled"
        );
        assert!(!disabled
            .child_env()
            .contains_key(crate::api::dependencies::HOOK_BROKER_URL_ENV));
        disabled.stop().await;
    }

    #[cfg(unix)]
    fn scan_test_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("stashbase-scan-hook-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.canonicalize().unwrap()
    }

    #[cfg(unix)]
    fn fake_scan_exe(dir: &std::path::Path, exit_code: i32, sleep_secs: u32) -> PathBuf {
        let path = dir.join("fake-stashbase");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nsleep {sleep_secs}\n\
                 echo \"args=$*\"\necho \"cwd=$(pwd -P)\"\n\
                 echo \"key=$STASHBASE_API_KEY\"\necho \"api_url=$STASHBASE_API_URL\"\necho \"restricted=$STASHBASE_SCAN_RESTRICTED\"\n\
                 echo \"hook_token=${{STASHBASE_HOOK_BROKER_TOKEN:-unset}}\"\n\
                 echo 'finding on stderr' >&2\nexit {exit_code}\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    async fn start_scan_proxy(exe: PathBuf, workdir: PathBuf, timeout: Duration) -> Proxy {
        Proxy::start_with_hook(
            HashMap::new(),
            ProxyPolicy::permissive(),
            None,
            None,
            Some(HookBrokerConfig {
                api_key: "parent-api-key".to_owned(),
                dependency_check: false,
                secret_scan: Some(SecretScanConfig {
                    workdir,
                    timeout,
                    isolation: ScanIsolation::Unconfined { exe },
                }),
                agent_hook: None,
            }),
        )
        .await
        .unwrap()
    }

    fn hook_token(proxy: &Proxy) -> String {
        proxy.child_env()[crate::api::dependencies::HOOK_BROKER_TOKEN_ENV].clone()
    }

    async fn post_to(url: String, token: Option<&str>) -> (u16, String) {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut request = client.post(url);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    #[cfg(unix)]
    async fn post_scan(proxy: &Proxy, mode: &str, token: Option<&str>) -> (u16, String) {
        let url = format!("{}/{mode}", proxy.child_env()[SCAN_BROKER_URL_ENV]);
        post_to(url, token).await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_scan_hook_runs_host_scan_in_workdir_with_parent_key_restricted() {
        let dir = scan_test_dir();
        let proxy = start_scan_proxy(
            fake_scan_exe(&dir, 0, 0),
            dir.clone(),
            Duration::from_secs(10),
        )
        .await;

        let (status, body) = post_scan(&proxy, "staged", Some(&hook_token(&proxy))).await;

        assert_eq!(status, 200, "{body}");
        assert!(body.contains("args=scan staged --json --silent"), "{body}");
        assert!(body.contains(&format!("cwd={}", dir.display())), "{body}");
        assert!(body.contains("key=parent-api-key"), "{body}");
        assert!(
            body.contains(&format!("api_url={}", crate::api::client::get_api_url())),
            "{body}"
        );
        assert!(body.contains("restricted=1"), "{body}");
        assert!(body.contains("hook_token=unset"), "{body}");
        assert!(body.contains("finding on stderr"), "{body}");
        assert!(!proxy.child_env().contains_key("STASHBASE_API_KEY"));
        assert!(!proxy
            .child_env()
            .contains_key(crate::api::dependencies::HOOK_BROKER_URL_ENV));
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_scan_hook_maps_findings_to_422_and_supports_unpushed() {
        let dir = scan_test_dir();
        let proxy = start_scan_proxy(
            fake_scan_exe(&dir, 1, 0),
            dir.clone(),
            Duration::from_secs(10),
        )
        .await;

        let (status, body) = post_scan(&proxy, "unpushed", Some(&hook_token(&proxy))).await;

        assert_eq!(status, 422, "{body}");
        assert!(
            body.contains("args=scan unpushed --json --silent"),
            "{body}"
        );
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_scan_hook_rejects_bad_token_and_unknown_mode() {
        let dir = scan_test_dir();
        let proxy = start_scan_proxy(
            fake_scan_exe(&dir, 0, 0),
            dir.clone(),
            Duration::from_secs(10),
        )
        .await;
        let token = hook_token(&proxy);

        assert_eq!(post_scan(&proxy, "staged", None).await.0, 403);
        assert_eq!(post_scan(&proxy, "staged", Some("wrong")).await.0, 403);
        assert_eq!(post_scan(&proxy, "changes", Some(&token)).await.0, 404);
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn secret_scan_route_is_not_served_when_only_dependency_check_is_allowed() {
        let proxy = Proxy::start_with_hook(
            HashMap::new(),
            ProxyPolicy::permissive(),
            None,
            None,
            Some(HookBrokerConfig {
                api_key: "parent-api-key".to_owned(),
                dependency_check: true,
                secret_scan: None,
                agent_hook: None,
            }),
        )
        .await
        .unwrap();
        assert!(!proxy.child_env().contains_key(SCAN_BROKER_URL_ENV));
        let url = proxy.child_env()[crate::api::dependencies::HOOK_BROKER_URL_ENV].replace(
            DEPENDENCY_HOOK_PATH,
            &format!("{SECRET_SCAN_HOOK_PATH}/staged"),
        );

        let (status, _) = post_to(url, Some(&hook_token(&proxy))).await;

        assert_eq!(status, 403);
        proxy.stop().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dependency_route_is_not_served_when_only_secret_scan_is_allowed() {
        let dir = scan_test_dir();
        let proxy = start_scan_proxy(
            fake_scan_exe(&dir, 0, 0),
            dir.clone(),
            Duration::from_secs(10),
        )
        .await;
        let url = proxy.child_env()[SCAN_BROKER_URL_ENV]
            .replace(SECRET_SCAN_HOOK_PATH, DEPENDENCY_HOOK_PATH);

        let (status, _) = post_to(url, Some(&hook_token(&proxy))).await;

        assert_eq!(status, 403);
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_scan_hook_times_out_with_504() {
        let dir = scan_test_dir();
        let proxy = start_scan_proxy(
            fake_scan_exe(&dir, 0, 5),
            dir.clone(),
            Duration::from_millis(300),
        )
        .await;

        let (status, body) = post_scan(&proxy, "staged", Some(&hook_token(&proxy))).await;

        assert_eq!(status, 504, "{body}");
        assert!(body.contains("proxy.secret_scan_timeout"), "{body}");
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_scan_hook_caps_huge_output_and_still_finishes() {
        let dir = scan_test_dir();
        let exe = dir.join("loud-stashbase");
        std::fs::write(
            &exe,
            "#!/bin/sh\nhead -c 5242880 /dev/zero | tr '\\0' a\nhead -c 5242880 /dev/zero | tr '\\0' b >&2\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        let proxy = start_scan_proxy(exe, dir.clone(), Duration::from_secs(10)).await;

        let (status, body) = post_scan(&proxy, "staged", Some(&hook_token(&proxy))).await;

        // 422 rather than 504: the excess was drained, so the scan exited.
        assert_eq!(status, 422);
        assert!(body.len() <= SECRET_SCAN_BODY_LIMIT, "{}", body.len());
        assert!(body.starts_with('a'));
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_scan_hooks_are_serialized() {
        let dir = scan_test_dir();
        let proxy = start_scan_proxy(
            fake_scan_exe(&dir, 0, 1),
            dir.clone(),
            Duration::from_secs(10),
        )
        .await;
        let token = hook_token(&proxy);

        let started = std::time::Instant::now();
        let (a, b) = tokio::join!(
            post_scan(&proxy, "staged", Some(&token)),
            post_scan(&proxy, "staged", Some(&token)),
        );

        assert_eq!((a.0, b.0), (200, 200));
        assert!(
            started.elapsed() >= Duration::from_secs(2),
            "scans ran concurrently"
        );
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    fn fake_hook_exe(dir: &std::path::Path, exit_code: i32) -> PathBuf {
        let path = dir.join("fake-stashbase-hooks");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\necho \"args=$*\"\necho \"stdin=$(cat)\"\n\
                 echo \"key=$STASHBASE_API_KEY\"\n\
                 echo \"hook_mode=${{STASHBASE_HOOK_MODE:-unset}}\"\nexit {exit_code}\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[cfg(unix)]
    async fn start_agent_hook_proxy(
        exe: PathBuf,
        workdir: PathBuf,
        dependency_check: bool,
    ) -> Proxy {
        Proxy::start_with_hook(
            HashMap::new(),
            ProxyPolicy::permissive(),
            None,
            None,
            Some(HookBrokerConfig {
                api_key: "parent-api-key".to_owned(),
                dependency_check,
                secret_scan: None,
                agent_hook: Some(SecretScanConfig {
                    workdir,
                    timeout: Duration::from_secs(10),
                    isolation: ScanIsolation::Unconfined { exe },
                }),
            }),
        )
        .await
        .unwrap()
    }

    #[cfg(unix)]
    async fn post_agent_hook(proxy: &Proxy, body: Vec<u8>) -> (u16, String) {
        let url = proxy.child_env()[AGENT_HOOK_URL_ENV].clone();
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(url)
            .bearer_auth(hook_token(proxy))
            .body(body)
            .send()
            .await
            .unwrap();
        (response.status().as_u16(), response.text().await.unwrap())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_hook_runs_the_host_cli_with_the_payload_as_stdin() {
        let dir = scan_test_dir();
        let proxy = start_agent_hook_proxy(fake_hook_exe(&dir, 0), dir.clone(), true).await;

        let (status, body) = post_agent_hook(
            &proxy,
            br#"{"tool_input":{"command":"npm i left-pad"}}"#.to_vec(),
        )
        .await;

        assert_eq!(status, 200, "{body}");
        assert!(body.contains("args=agent hooks"), "{body}");
        assert!(
            body.contains(r#"stdin={"tool_input":{"command":"npm i left-pad"}}"#),
            "{body}"
        );
        assert!(body.contains("key=parent-api-key"), "{body}");
        // Calls the API directly rather than looping back into the broker.
        assert!(body.contains("hook_mode=unset"), "{body}");
        assert!(!proxy.child_env().contains_key("STASHBASE_API_KEY"));
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_hook_reports_how_a_failed_hook_exited() {
        let dir = scan_test_dir();
        let proxy = start_agent_hook_proxy(fake_hook_exe(&dir, 3), dir.clone(), true).await;

        let (status, body) = post_agent_hook(&proxy, b"{}".to_vec()).await;

        assert_eq!(status, 502, "{body}");
        assert!(body.contains("stashbase agent hooks exited with"), "{body}");
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_hook_rejects_an_oversized_payload() {
        let dir = scan_test_dir();
        let proxy = start_agent_hook_proxy(fake_hook_exe(&dir, 0), dir.clone(), true).await;

        let (status, _) = post_agent_hook(&proxy, vec![b'a'; AGENT_HOOK_BODY_LIMIT + 1]).await;

        assert_eq!(status, 413);
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_hook_is_not_served_without_dependency_check() {
        let dir = scan_test_dir();
        let proxy = start_agent_hook_proxy(fake_hook_exe(&dir, 0), dir.clone(), false).await;
        assert!(!proxy.child_env().contains_key(AGENT_HOOK_URL_ENV));
        let url = format!(
            "{}{AGENT_HOOK_PATH}",
            proxy.child_env()["HTTP_PROXY"].trim_end_matches('/')
        );

        let (status, _) = post_to(url, Some(&hook_token(&proxy))).await;

        assert_eq!(status, 403);
        proxy.stop().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn child_environment_uses_the_binding_name_for_its_default_placeholder() {
        let proxy = Proxy::start(
            HashMap::from([("GITHUB_TOKEN".to_owned(), "real-token".to_owned())]),
            ProxyPolicy::permissive(),
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            proxy.child_env().get("GITHUB_TOKEN").map(String::as_str),
            Some("**STASHBASE_GITHUB_TOKEN**")
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn child_environment_marks_the_session_so_telemetry_stays_off() {
        // A Stashbase CLI run by the agent must never send telemetry, even if
        // the profile's egress policy would allow the API host.
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();

        assert_eq!(
            proxy
                .child_env()
                .get("STASHBASE_SANDBOX")
                .map(String::as_str),
            Some("1")
        );
        proxy.stop().await;
    }

    /// Sends a tool call byte for byte through the proxy, to a server with
    /// tool rules on `/mcp`. Returns the status line and the path it reached.
    async fn raw_tool_call(target: &str, headers: &str, tool: &str) -> (String, Option<String>) {
        raw_mcp_request(
            "POST",
            target,
            headers,
            &tools_call(tool, serde_json::json!({})),
        )
        .await
    }

    async fn raw_mcp_request(
        method: &str,
        target: &str,
        headers: &str,
        body: &str,
    ) -> (String, Option<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (requests, mut received) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let requests = requests.clone();
                let service = service_fn(move |request: Request<Incoming>| {
                    let _ = requests.send(request.uri().path().to_owned());
                    async {
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"{}"))))
                    }
                });
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), service));
            }
        });
        let mut policy = mcp_test_policy();
        policy.mcp_rules = vec![endpoint_rule("/mcp", "read")];
        policy.allowed_egress_hosts = HashSet::from(["127.0.0.1".to_owned()]);
        policy.egress_hosts_configured = true;
        policy.strict_deny = true;
        let proxy = Proxy::start(HashMap::new(), policy, None).await.unwrap();
        let url = reqwest::Url::parse(&proxy.child_env()["HTTP_PROXY"]).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", url.port().unwrap()))
            .await
            .unwrap();
        let request = format!(
            "{method} http://{address}{target} HTTP/1.1\r\nHost: {address}\r\n{headers}\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut buffer = vec![0; 4096];
        let count = timeout(Duration::from_secs(5), stream.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let status = String::from_utf8_lossy(&buffer[..count])
            .lines()
            .next()
            .unwrap_or_default()
            .to_owned();
        proxy.stop().await;
        (status, received.try_recv().ok())
    }

    fn endpoint_rule(path: &str, tool: &str) -> AgentMcpRule {
        AgentMcpRule {
            effect: AgentHttpRuleEffect::Allow,
            hosts: vec!["127.0.0.1".to_owned()],
            paths: vec![path.to_owned()],
            tools: vec![tool.to_owned()],
            arguments: Default::default(),
            allow_fields: None,
        }
    }

    #[tokio::test]
    async fn mcp_tool_rules_hold_however_the_endpoint_is_written() {
        for target in [
            "/mcp",
            "/mcp?x=1",
            "/x/../mcp",
            "/x/%2e%2e/mcp",
            "//mcp",
            "/mcp/",
            "/%6dcp",
            "/MCP",
            "/mcp;x=1",
        ] {
            let (status, reached) = raw_tool_call(target, "", "delete").await;
            assert!(status.contains("403"), "{target}: {status}");
            assert_eq!(reached, None, "{target}");
        }
        let (status, reached) = raw_tool_call("/mcp/", "", "read").await;
        assert!(status.contains("200"), "{status}");
        assert_eq!(reached.as_deref(), Some("/mcp/"));
        // Another endpoint on the same host has no tool rules.
        let (status, _) = raw_tool_call("/mcp-other", "", "delete").await;
        assert!(status.contains("200"), "{status}");
    }

    #[tokio::test]
    async fn mcp_tool_rules_hold_for_requests_offering_an_upgrade() {
        let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n";
        let (status, reached) = raw_tool_call("/mcp", upgrade, "delete").await;
        assert!(status.contains("403"), "{status}");
        assert_eq!(reached, None);
        let (status, reached) = raw_tool_call("/mcp", upgrade, "read").await;
        assert!(status.contains("200"), "{status}");
        assert_eq!(reached.as_deref(), Some("/mcp"));
    }

    #[tokio::test]
    async fn mcp_endpoints_take_bodies_only_with_post() {
        let call = tools_call("delete", serde_json::json!({}));
        for method in ["PUT", "PATCH", "DELETE", "GET"] {
            let (status, reached) = raw_mcp_request(method, "//mcp", "", &call).await;
            assert!(status.contains("403"), "{method}: {status}");
            assert_eq!(reached, None, "{method}");
        }
        for method in ["GET", "DELETE"] {
            let (status, _) = raw_mcp_request(method, "/mcp", "", "").await;
            assert!(status.contains("200"), "{method}: {status}");
        }
    }

    #[test]
    fn mcp_wildcards_do_not_hide_narrower_endpoints() {
        let mut policy = mcp_test_policy();
        policy.mcp_rules = vec![
            endpoint_rule("/*", "any"),
            endpoint_rule("/mcp", "exact"),
            endpoint_rule("/team/*", "team"),
        ];
        for (path, tools) in [
            ("//mcp", vec!["any", "exact"]),
            ("//team/a", vec!["any", "team"]),
            ("/other", vec!["any"]),
        ] {
            let endpoint = mcp_endpoint_path(&policy, Some("127.0.0.1"), path);
            let matched = policy
                .mcp_rules
                .iter()
                .filter(|rule| rule.paths.iter().any(|p| path_matches(p, &endpoint)))
                .map(|rule| rule.tools[0].as_str())
                .collect::<Vec<_>>();
            assert_eq!(matched, tools, "{path}");
        }
    }

    #[test]
    fn mcp_endpoint_path_prefers_the_exact_endpoint() {
        let mut policy = mcp_test_policy();
        policy.mcp_rules = vec![
            endpoint_rule("/mcp", "a"),
            endpoint_rule("/MCP", "b"),
            endpoint_rule("/team/*", "c"),
            endpoint_rule("/slash/", "d"),
        ];
        let resolve = |path| mcp_endpoint_path(&policy, Some("127.0.0.1"), path);
        for (path, endpoint) in [
            ("/MCP", "/MCP"),
            ("/MCP/", "/MCP"),
            ("//mcp", "/mcp"),
            ("/team/a", "/team/a"),
            ("//team/a", "/team/"),
            ("/slash", "/slash/"),
            ("/teams", "/teams"),
            ("/other/", "/other/"),
        ] {
            assert_eq!(resolve(path), endpoint, "{path}");
        }
        assert_eq!(
            mcp_endpoint_path(&policy, Some("example.com"), "//mcp"),
            "//mcp"
        );
    }

    #[tokio::test]
    async fn redirects_reauthorize_the_credential_for_the_redirected_path() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (requests, mut received) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(move |request: Request<Incoming>| {
                let requests = requests.clone();
                async move {
                    let _ = requests.send(request.uri().path().to_owned());
                    let response = if request.uri().path() == "/allowed" {
                        Response::builder()
                            .status(StatusCode::FOUND)
                            .header(LOCATION, "/blocked")
                            .body(Full::new(Bytes::new()))
                            .unwrap()
                    } else {
                        Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(Full::new(Bytes::new()))
                            .unwrap()
                    };
                    Ok::<_, Infallible>(response)
                }
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "GITHUB_TOKEN".to_owned(),
                SecretHttpPolicy::Rules(vec![
                    AgentHttpRule {
                        allow_fields: None,
                        body: Default::default(),
                        effect: AgentHttpRuleEffect::Allow,
                        hosts: vec!["127.0.0.1".to_owned()],
                        methods: vec!["GET".to_owned()],
                        paths: vec!["/allowed".to_owned()],
                    },
                    AgentHttpRule {
                        allow_fields: None,
                        body: Default::default(),
                        effect: AgentHttpRuleEffect::Deny,
                        hosts: vec!["127.0.0.1".to_owned()],
                        methods: vec!["GET".to_owned()],
                        paths: vec!["/blocked".to_owned()],
                    },
                ]),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::new(),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: false,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };
        let proxy = Proxy::start(
            HashMap::from([("GITHUB_TOKEN".to_owned(), "real-token".to_owned())]),
            policy,
            None,
        )
        .await
        .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/allowed"))
            .header(AUTHORIZATION, "Bearer **STASHBASE_GITHUB_TOKEN**")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(received.recv().await.as_deref(), Some("/allowed"));
        assert!(timeout(Duration::from_millis(100), received.recv())
            .await
            .is_err());
        proxy.stop().await;
    }

    #[tokio::test]
    async fn body_conditions_decide_credential_injection_and_forward_exact_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, mut received) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let sender = sender.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| {
                        let sender = sender.clone();
                        async move {
                            let authorization = request
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_owned);
                            let bytes = request.into_body().collect().await.unwrap().to_bytes();
                            let _ = sender.send((authorization, bytes));
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::NO_CONTENT)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "MAIL_KEY".to_owned(),
                SecretHttpPolicy::Rules(vec![AgentHttpRule {
                    allow_fields: None,
                    effect: AgentHttpRuleEffect::Allow,
                    hosts: vec!["127.0.0.1".to_owned()],
                    methods: vec!["POST".to_owned()],
                    paths: vec!["/v1/messages".to_owned()],
                    body: toml::from_str("send = false\nto = [\"support@acme.com\"]").unwrap(),
                }]),
            )]),
            ..ProxyPolicy::permissive()
        };
        let proxy = Proxy::start(
            HashMap::from([("MAIL_KEY".to_owned(), "real-key".to_owned())]),
            ProxyPolicy {
                strict_deny: true,
                ..policy
            },
            None,
        )
        .await
        .unwrap();
        let client = proxy_client(&proxy);
        let send = |body: &'static str, content_type: &'static str, encoding: Option<&str>| {
            let mut request = client
                .post(format!("http://{address}/v1/messages"))
                .header(AUTHORIZATION, "Bearer **STASHBASE_MAIL_KEY**")
                .header(CONTENT_TYPE, content_type)
                .body(body);
            if let Some(encoding) = encoding {
                request = request.header("content-encoding", encoding);
            }
            request.send()
        };
        let denial = |response: reqwest::Response| async move {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let error: crate::models::api_client::ApiErrorResponse =
                serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
            assert_eq!(error.error.code, "proxy.credential_not_allowed");
            error.error.message.unwrap_or_default()
        };

        let allowed = "{ \"send\": false,  \"to\": [\"support@acme.com\"] }";
        let response = send(allowed, "application/json; charset=utf-8", None)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let (authorization, bytes) = received.recv().await.unwrap();
        assert_eq!(authorization.as_deref(), Some("Bearer real-key"));
        assert_eq!(bytes, Bytes::from(allowed));

        let message = denial(
            send(
                r#"{"send":true,"to":["support@acme.com"]}"#,
                "application/json",
                None,
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(message.contains("rule 1: body.send"), "{message}");
        assert!(!message.contains("true"), "{message}");
        let message = denial(
            send(
                r#"{"send":false,"to":["support@acme.com"]}"#,
                "application/json",
                Some("gzip"),
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(message.contains("body unreadable: encoding"), "{message}");
        let message = denial(
            send("send=false", "application/x-www-form-urlencoded", None)
                .await
                .unwrap(),
        )
        .await;
        assert!(
            message.contains("body unreadable: content_type"),
            "{message}"
        );
        let message = denial(
            send(
                r#"{"send":false,"send":true,"to":["support@acme.com"]}"#,
                "application/json",
                None,
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(
            message.contains("body unreadable: duplicate_key"),
            "{message}"
        );
        let oversized: &'static str = Box::leak(
            format!(
                r#"{{"send":false,"to":["support@acme.com"],"pad":"{}"}}"#,
                "x".repeat(BODY_CONDITION_MAX_BYTES)
            )
            .into_boxed_str(),
        );
        let message = denial(send(oversized, "application/json", None).await.unwrap()).await;
        assert!(message.contains("body unreadable: size"), "{message}");
        assert!(timeout(Duration::from_millis(100), received.recv())
            .await
            .is_err());
        proxy.stop().await;
    }

    #[tokio::test]
    async fn secret_rule_host_outside_configured_egress_is_reachable_only_with_its_secret() {
        let (address, authorization) = start_backend().await;
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "GITHUB_TOKEN".to_owned(),
                SecretHttpPolicy::Rules(vec![AgentHttpRule {
                    allow_fields: None,
                    body: Default::default(),
                    effect: AgentHttpRuleEffect::Allow,
                    hosts: vec!["127.0.0.1".to_owned()],
                    methods: vec!["GET".to_owned()],
                    paths: vec!["/mcp".to_owned()],
                }]),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::from(["chatgpt.com".to_owned()]),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: true,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };
        let proxy = Proxy::start(
            HashMap::from([("GITHUB_TOKEN".to_owned(), "real-token".to_owned())]),
            policy,
            None,
        )
        .await
        .unwrap();
        let client = proxy_client(&proxy);

        let without_secret = client
            .get(format!("http://{address}/mcp"))
            .send()
            .await
            .unwrap();
        assert_eq!(without_secret.status(), StatusCode::FORBIDDEN);
        let error: crate::models::api_client::ApiErrorResponse =
            serde_json::from_slice(&without_secret.bytes().await.unwrap()).unwrap();
        assert_eq!(error.error.code, "proxy.host_not_allowed");

        let with_secret = client
            .get(format!("http://{address}/mcp"))
            .header(AUTHORIZATION, "Bearer **STASHBASE_GITHUB_TOKEN**")
            .send()
            .await
            .unwrap();
        assert_eq!(with_secret.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            authorization.await.unwrap().as_deref(),
            Some("Bearer real-token")
        );
        proxy.stop().await;
    }

    #[test]
    fn egress_wildcard_allows_any_destination_without_widening_secret_hosts() {
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "**STASHBASE_GH_TOKEN**".to_owned(),
                SecretHttpPolicy::LegacyHosts(HashSet::from(["api.github.com".to_owned()])),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::from(["*".to_owned()]),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: true,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };

        assert!(policy_allows_egress(&policy, "example.com"));
        assert!(matches!(
            &policy.secret_policies["**STASHBASE_GH_TOKEN**"],
            SecretHttpPolicy::LegacyHosts(hosts)
                if !hosts.iter().any(|allowed| host_matches(allowed, "example.com"))
        ));
    }

    #[test]
    fn denied_hosts_override_wildcard_egress_and_secret_destinations() {
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "**STASHBASE_GH_TOKEN**".to_owned(),
                SecretHttpPolicy::LegacyHosts(HashSet::from(["api.stashbase.dev".to_owned()])),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::from(["*".to_owned()]),
            denied_hosts: HashSet::from(["api.stashbase.dev".to_owned()]),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: true,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };
        let state = ProxyState {
            address_guard: AddressGuard::new(
                ProxyPolicy::permissive(),
                Arc::new(RwLock::new(None)),
            ),
            redactor: None,
            secrets: Arc::new(HashMap::new()),
            policy,
            client: reqwest::Client::new(),
            remote_ca: None,
            certificate_authority: Arc::new(
                CertifiedIssuer::self_signed(
                    CertificateParams::default(),
                    KeyPair::generate().unwrap(),
                )
                .unwrap(),
            ),
            audit_log: None,
            connections: Arc::new(ActiveConnections::default()),
            remote: None,
            mcp_inspection_token: "inspection-token".to_owned(),
            hook_broker: None,
            revocation_path: Arc::new(RwLock::new(None)),
            listen_address: "127.0.0.1:1".parse().unwrap(),
            mcp_broker: Default::default(),
        };

        assert!(state.host_allowed_for_connect(Some("chatgpt.com")));
        assert!(!state.host_allowed_for_connect(Some("api.stashbase.dev")));
    }

    #[test]
    fn secret_hosts_do_not_need_configured_egress() {
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "**STASHBASE_CONTEXT7_API_KEY**".to_owned(),
                SecretHttpPolicy::LegacyHosts(HashSet::from(["mcp.context7.com".to_owned()])),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::from(["chatgpt.com".to_owned()]),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: true,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };
        let state = ProxyState {
            address_guard: AddressGuard::new(
                ProxyPolicy::permissive(),
                Arc::new(RwLock::new(None)),
            ),
            redactor: None,
            secrets: Arc::new(HashMap::new()),
            policy,
            client: reqwest::Client::new(),
            remote_ca: None,
            certificate_authority: Arc::new(
                CertifiedIssuer::self_signed(
                    CertificateParams::default(),
                    KeyPair::generate().unwrap(),
                )
                .unwrap(),
            ),
            audit_log: None,
            connections: Arc::new(ActiveConnections::default()),
            remote: None,
            mcp_inspection_token: "inspection-token".to_owned(),
            hook_broker: None,
            revocation_path: Arc::new(RwLock::new(None)),
            listen_address: "127.0.0.1:1".parse().unwrap(),
            mcp_broker: Default::default(),
        };

        assert!(state.host_allowed_for_connect(Some("mcp.context7.com")));
        assert!(state.host_allowed_for_connect(Some("chatgpt.com")));
        assert!(!state.host_allowed_for_connect(Some("example.com")));
        // Without the secret, a secret-only host is still not ordinary egress.
        assert!(!state.host_allowed_for_ordinary_request(Some("mcp.context7.com")));
        assert!(state.host_allowed_for_ordinary_request(Some("chatgpt.com")));
    }

    #[test]
    fn recognizes_authorities_naming_the_proxy_listener() {
        let gateway: std::net::SocketAddr = "172.18.0.1:45933".parse().unwrap();
        assert!(authority_is_listener("172.18.0.1:45933", gateway));
        assert!(!authority_is_listener("172.18.0.1:8080", gateway));
        assert!(!authority_is_listener("172.18.0.2:45933", gateway));
        assert!(!authority_is_listener("example.com:45933", gateway));
        let loopback: std::net::SocketAddr = "127.0.0.1:5000".parse().unwrap();
        assert!(authority_is_listener("localhost:5000", loopback));
        assert!(authority_is_listener("127.0.0.1:5000", loopback));
        assert!(!authority_is_listener("127.0.0.1", loopback));
    }

    #[test]
    fn an_ip_on_the_proxy_port_is_the_proxy_seen_through_docker() {
        let listen: std::net::SocketAddr = "127.0.0.1:5000".parse().unwrap();
        assert!(reached_through_forwarded_port("0.250.250.254:5000", listen));
        assert!(!reached_through_forwarded_port("0.250.250.254:443", listen));
        assert!(!reached_through_forwarded_port("example.com:5000", listen));
    }

    #[tokio::test]
    async fn refuses_a_plain_request_addressed_to_the_proxy_itself() {
        // The Docker backend's firewall check sends exactly this: an
        // origin-form GET to the proxy's own address. With permissive egress
        // it used to be forwarded back into the proxy until fds ran out.
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();
        let address = proxy.child_env()["HTTP_PROXY"]
            .trim_start_matches("http://")
            .to_owned();
        let mut stream = tokio::net::TcpStream::connect(&address).await.unwrap();
        tokio::io::AsyncWriteExt::write_all(
            &mut stream,
            format!("GET / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut response = String::new();
        tokio::io::AsyncReadExt::read_to_string(&mut stream, &mut response)
            .await
            .unwrap();
        assert!(
            response.starts_with("HTTP/1.1 508"),
            "unexpected response: {response}"
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn rewrites_a_placeholder_before_forwarding_a_http_request() {
        let (address, authorization) = start_backend().await;
        let proxy = Proxy::start(
            HashMap::from([("GH_TOKEN".to_owned(), "real-token".to_owned())]),
            ProxyPolicy::permissive(),
            None,
        )
        .await
        .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/"))
            .header(AUTHORIZATION, "Bearer **STASHBASE_GH_TOKEN**")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            authorization.await.unwrap().as_deref(),
            Some("Bearer real-token")
        );
        proxy.stop().await;
    }

    /// An upstream that reflects the request's Authorization header in a
    /// response header and body, like httpbin's `/headers`. With
    /// `content_encoding`, it labels the body with that encoding.
    async fn start_echo_backend(
        content_encoding: Option<&'static str>,
    ) -> (std::net::SocketAddr, oneshot::Receiver<Option<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (accept_encoding, receiver) = oneshot::channel();
        let accept_encoding = Arc::new(std::sync::Mutex::new(Some(accept_encoding)));
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(move |request: Request<Incoming>| {
                let header = |name| {
                    request
                        .headers()
                        .get(name)
                        .and_then(|value: &HeaderValue| value.to_str().ok())
                        .map(str::to_owned)
                };
                let authorization = header(AUTHORIZATION).unwrap_or_default();
                if let Some(sender) = accept_encoding.lock().unwrap().take() {
                    let _ = sender.send(header(hyper::header::ACCEPT_ENCODING));
                }
                async move {
                    let mut response = Response::builder()
                        .status(StatusCode::OK)
                        .header("x-echo", authorization.clone());
                    if let Some(encoding) = content_encoding {
                        response = response.header(hyper::header::CONTENT_ENCODING, encoding);
                    }
                    Ok::<_, Infallible>(
                        response
                            .body(Full::new(Bytes::from(format!(
                                r#"{{"headers":{{"Authorization":"{authorization}"}}}}"#
                            ))))
                            .unwrap(),
                    )
                }
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        (address, receiver)
    }

    #[tokio::test]
    async fn redacts_a_credential_the_upstream_reflects() {
        let (address, accept_encoding) = start_echo_backend(None).await;
        let proxy = Proxy::start(
            HashMap::from([("GH_TOKEN".to_owned(), "real-token-123".to_owned())]),
            ProxyPolicy::permissive(),
            None,
        )
        .await
        .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/headers"))
            .header(AUTHORIZATION, "Bearer **STASHBASE_GH_TOKEN**")
            .header(hyper::header::ACCEPT_ENCODING, "x-agent-only")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()["x-echo"],
            "Bearer **STASHBASE_GH_TOKEN**"
        );
        let body = response.text().await.unwrap();
        assert!(!body.contains("real-token-123"), "{body}");
        assert!(body.contains("Bearer **STASHBASE_GH_TOKEN**"), "{body}");
        // The agent's Accept-Encoding is replaced with one the proxy decodes.
        let accept_encoding = accept_encoding.await.unwrap().unwrap_or_default();
        assert!(
            !accept_encoding.contains("x-agent-only"),
            "{accept_encoding}"
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn redacts_a_credential_reflected_to_a_request_offering_an_upgrade() {
        for (encoding, status) in [
            (None, StatusCode::OK),
            (Some("x-custom"), StatusCode::BAD_GATEWAY),
        ] {
            let (address, accept_encoding) = start_echo_backend(encoding).await;
            let proxy = Proxy::start(
                HashMap::from([("GH_TOKEN".to_owned(), "real-token-123".to_owned())]),
                ProxyPolicy::permissive(),
                None,
            )
            .await
            .unwrap();

            let response = proxy_client(&proxy)
                .get(format!("http://{address}/headers"))
                .header(AUTHORIZATION, "Bearer **STASHBASE_GH_TOKEN**")
                .header(hyper::header::ACCEPT_ENCODING, "x-agent-only")
                .header(hyper::header::CONNECTION, "upgrade")
                .header(hyper::header::UPGRADE, "websocket")
                .send()
                .await
                .unwrap();

            assert_eq!(response.status(), status);
            let headers = format!("{:?}", response.headers());
            assert!(!headers.contains("real-token-123"), "{headers}");
            let body = response.text().await.unwrap();
            assert!(!body.contains("real-token-123"), "{body}");
            if status == StatusCode::OK {
                assert!(headers.contains("**STASHBASE_GH_TOKEN**"), "{headers}");
                assert!(body.contains("Bearer **STASHBASE_GH_TOKEN**"), "{body}");
            }
            assert_eq!(accept_encoding.await.unwrap(), None);
            proxy.stop().await;
        }
    }

    #[tokio::test]
    async fn refuses_a_credential_response_it_cannot_decode() {
        let (address, _) = start_echo_backend(Some("x-custom")).await;
        let proxy = Proxy::start(
            HashMap::from([("GH_TOKEN".to_owned(), "real-token-123".to_owned())]),
            ProxyPolicy::permissive(),
            None,
        )
        .await
        .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/headers"))
            .header(AUTHORIZATION, "Bearer **STASHBASE_GH_TOKEN**")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = response.text().await.unwrap();
        assert!(body.contains("proxy.response_not_inspectable"), "{body}");
        assert!(!body.contains("real-token-123"), "{body}");
        proxy.stop().await;
    }

    #[test]
    fn a_request_may_name_only_its_destination() {
        let names_another = |uri: &str, names: &[&str], host: &str| {
            let mut request = Request::builder().uri(uri);
            for name in names {
                request = request.header(HOST, *name);
            }
            names_another_host(&request.body(()).unwrap(), Some(host))
        };
        for (uri, names, host) in [
            ("/", &["api.github.com"][..], "api.github.com"),
            ("/", &["API.GitHub.com.:443"], "api.github.com"),
            ("/", &[], "api.github.com"),
            ("/", &["[::1]:8080"], "::1"),
            (
                "http://api.github.com:80/",
                &["api.github.com"],
                "api.github.com",
            ),
        ] {
            assert!(!names_another(uri, names, host), "{uri} {names:?}");
        }
        for (uri, names) in [
            ("/", &["elsewhere.example"][..]),
            ("/", &["api.github.com", "elsewhere.example"]),
            ("/", &["api.github.com.elsewhere.example"]),
            ("/", &[""]),
            ("http://elsewhere.example/", &["api.github.com"]),
        ] {
            assert!(
                names_another(uri, names, "api.github.com"),
                "{uri} {names:?}"
            );
        }
    }

    /// Sends a request naming `host` to a local server through the proxy.
    /// Returns the proxy's status and the Authorization the server received.
    async fn send_naming_host(
        host: Option<&str>,
        authorization: &str,
        upgrade: bool,
    ) -> (StatusCode, Option<String>) {
        let (address, mut received) = start_backend().await;
        let proxy = Proxy::start(
            HashMap::from([("GH_TOKEN".to_owned(), "real-token-123".to_owned())]),
            ProxyPolicy::permissive(),
            None,
        )
        .await
        .unwrap();
        let mut request = proxy_client(&proxy)
            .get(format!("http://{address}/"))
            .header(AUTHORIZATION, authorization);
        if let Some(host) = host {
            request = request.header(HOST, host);
        }
        if upgrade {
            request = request
                .header(hyper::header::CONNECTION, "upgrade")
                .header(hyper::header::UPGRADE, "websocket");
        }
        let status = request.send().await.unwrap().status();
        proxy.stop().await;
        (status, received.try_recv().ok().flatten())
    }

    #[tokio::test]
    async fn a_credential_is_not_sent_with_a_host_header_naming_another_site() {
        let placeholder = "Bearer **STASHBASE_GH_TOKEN**";
        for upgrade in [false, true] {
            let (status, received) =
                send_naming_host(Some("elsewhere.example"), placeholder, upgrade).await;
            assert_eq!(received, None, "upgrade: {upgrade}");
            assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
        }
        // The destination's own name works, with or without its port.
        for host in [None, Some("127.0.0.1")] {
            let (status, received) = send_naming_host(host, placeholder, false).await;
            assert_eq!(status, StatusCode::NO_CONTENT);
            assert_eq!(received.as_deref(), Some("Bearer real-token-123"));
        }
        // Without a credential the header is the agent's business.
        let (status, received) = send_naming_host(Some("elsewhere.example"), "own", false).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(received.as_deref(), Some("own"));
    }

    #[tokio::test]
    async fn refuses_a_credential_over_plain_http_to_a_remote_host() {
        let proxy = Proxy::start(
            HashMap::from([("GH_TOKEN".to_owned(), "real-token".to_owned())]),
            ProxyPolicy::permissive(),
            None,
        )
        .await
        .unwrap();

        // Refused before any connection: `.invalid` never resolves.
        let response = proxy_client(&proxy)
            .get("http://api.example.invalid/")
            .header(AUTHORIZATION, "Bearer **STASHBASE_GH_TOKEN**")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = response.text().await.unwrap();
        assert!(body.contains("proxy.credential_requires_https"), "{body}");
        assert!(!body.contains("real-token"));
        proxy.stop().await;
    }

    #[test]
    fn only_unencrypted_requests_to_non_loopback_hosts_are_plaintext() {
        assert!(sends_in_plaintext(
            Some("http"),
            false,
            Some("api.github.com")
        ));
        assert!(sends_in_plaintext(None, false, Some("api.github.com")));
        assert!(sends_in_plaintext(None, false, None));
        assert!(!sends_in_plaintext(None, true, Some("api.github.com")));
        assert!(!sends_in_plaintext(
            Some("HTTPS"),
            false,
            Some("api.github.com")
        ));
        for host in [
            "localhost",
            "app.localhost",
            "127.0.0.1",
            "127.1.2.3",
            "::1",
            "[::1]",
        ] {
            assert!(
                !sends_in_plaintext(Some("http"), false, Some(host)),
                "{host}"
            );
        }
        assert!(sends_in_plaintext(
            Some("http"),
            false,
            Some("localhost.example.com")
        ));
        assert!(sends_in_plaintext(Some("http"), false, Some("10.0.0.5")));
    }

    #[tokio::test]
    async fn every_env_name_gets_the_same_placeholder_and_never_the_real_value() {
        let (address, authorization) = start_backend().await;
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "GITHUB_TOKEN".to_owned(),
                SecretHttpPolicy::LegacyHosts(HashSet::from(["127.0.0.1".to_owned()])),
            )]),
            allowed_egress_hosts: HashSet::from(["*".to_owned()]),
            child_env_names: HashMap::from([(
                "GITHUB_TOKEN".to_owned(),
                vec!["GITHUB_TOKEN".to_owned(), "GH_TOKEN".to_owned()],
            )]),
            ..ProxyPolicy::permissive()
        };
        let proxy = Proxy::start(
            HashMap::from([("GITHUB_TOKEN".to_owned(), "real-token".to_owned())]),
            policy,
            None,
        )
        .await
        .unwrap();

        let child_env = proxy.child_env();
        assert_eq!(child_env["GITHUB_TOKEN"], "**STASHBASE_GITHUB_TOKEN**");
        assert_eq!(child_env["GH_TOKEN"], child_env["GITHUB_TOKEN"]);
        assert!(!child_env.values().any(|value| value.contains("real-token")));

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/"))
            .header(AUTHORIZATION, format!("Bearer {}", child_env["GH_TOKEN"]))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            authorization.await.unwrap().as_deref(),
            Some("Bearer real-token")
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn remote_run_exposes_the_placeholder_under_every_env_name() {
        let (address, _host) = start_backend_capturing(HOST).await;
        let mut remote = remote_test_config(address);
        remote.placeholders =
            HashMap::from([("GITHUB".to_owned(), "opaque-placeholder".to_owned())]);
        remote.child_env = HashMap::from([(
            "GITHUB".to_owned(),
            vec!["GITHUB_TOKEN".to_owned(), "GH_TOKEN".to_owned()],
        )]);
        let proxy = Proxy::start_remote_with_port(remote, ProxyPolicy::permissive(), None, None)
            .await
            .unwrap();

        assert_eq!(proxy.child_env()["GITHUB_TOKEN"], "opaque-placeholder");
        assert_eq!(proxy.child_env()["GH_TOKEN"], "opaque-placeholder");
        assert!(!proxy.child_env().contains_key("GITHUB"));
        proxy.stop().await;
    }

    #[tokio::test]
    async fn rewrites_a_placeholder_when_the_binding_is_renamed_via_env() {
        // Mirrors an agent profile binding `[secrets.GH_TOKEN]` with
        // `env = "GITHUB_PAT_TOKEN"`: the secret is fetched under the
        // source name `GH_TOKEN`, but both the child-visible env var and
        // the policy/secret map are keyed by the renamed target name, the
        // same way `secret_child_name` renames both in root.rs.
        let (address, authorization) = start_backend().await;
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "GITHUB_PAT_TOKEN".to_owned(),
                SecretHttpPolicy::LegacyHosts(HashSet::from(["127.0.0.1".to_owned()])),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::from(["*".to_owned()]),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: true,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };
        let proxy = Proxy::start(
            HashMap::from([("GITHUB_PAT_TOKEN".to_owned(), "real-token".to_owned())]),
            policy,
            None,
        )
        .await
        .unwrap();

        assert_eq!(
            proxy
                .child_env()
                .get("GITHUB_PAT_TOKEN")
                .map(String::as_str),
            Some("**STASHBASE_GITHUB_PAT_TOKEN**")
        );
        assert!(!proxy.child_env().contains_key("GH_TOKEN"));

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/"))
            .header(AUTHORIZATION, "Bearer **STASHBASE_GITHUB_PAT_TOKEN**")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            authorization.await.unwrap().as_deref(),
            Some("Bearer real-token")
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn secret_hosts_do_not_grant_ordinary_egress() {
        let (address, authorization) = start_backend().await;
        let policy = ProxyPolicy {
            secret_policies: HashMap::from([(
                "GH_TOKEN".to_owned(),
                SecretHttpPolicy::LegacyHosts(HashSet::from(["127.0.0.1".to_owned()])),
            )]),
            secret_injections: HashMap::new(),
            allowed_egress_hosts: HashSet::new(),
            denied_hosts: HashSet::new(),
            denied_read_paths: Vec::new(),
            denied_write_paths: Vec::new(),
            allow_network_listeners: false,
            egress_hosts_configured: false,
            strict_deny: true,
            mcp_rules: Vec::new(),
            backend: SandboxBackend::Native,
            sandbox_image: None,
            sandbox_dockerfile: None,
            sandbox_memory: None,
            sandbox_cpus: None,
            worktree: false,
            worktree_resume: None,
            sandbox_isolated_paths: Vec::new(),
            workspace_extra_paths: Vec::new(),
            config_env: Default::default(),
            child_env_names: Default::default(),
            stdio_mcp_servers: Default::default(),
        };
        let proxy = Proxy::start(
            HashMap::from([("GH_TOKEN".to_owned(), "real-token".to_owned())]),
            policy,
            None,
        )
        .await
        .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(timeout(Duration::from_millis(100), authorization)
            .await
            .is_err());

        proxy.stop().await;
    }

    /// Sends a raw CONNECT for `target` and returns the stream and status line.
    async fn raw_connect(proxy: &Proxy, target: &str) -> (TcpStream, String) {
        let proxy_address = proxy.child_env()["HTTP_PROXY"].trim_start_matches("http://");
        let mut stream = TcpStream::connect(proxy_address).await.unwrap();
        stream
            .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0; 1];
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap();
        (stream, head.lines().next().unwrap().to_owned())
    }

    async fn echo_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = [0; 4];
                    if stream.read_exact(&mut buffer).await.is_ok() {
                        let _ = stream.write_all(&buffer).await;
                    }
                });
            }
        });
        address
    }

    #[tokio::test]
    async fn ca_bundle_also_trusts_system_roots() {
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();
        let bundle = fs::read(&proxy.child_env()["SSL_CERT_FILE"]).unwrap();
        let certificates = count_pem_certificates(&bundle);
        let system = rustls_native_certs::load_native_certs().certs.len();
        assert_eq!(certificates, 1 + system);
        proxy.stop().await;
    }

    fn count_pem_certificates(bundle: &[u8]) -> usize {
        String::from_utf8_lossy(bundle)
            .matches("BEGIN CERTIFICATE")
            .count()
    }

    #[tokio::test]
    async fn connect_to_a_host_without_rules_is_a_plain_tunnel() {
        let backend = echo_server().await;
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();

        let (mut stream, status) = raw_connect(&proxy, &backend.to_string()).await;
        assert!(status.contains("200"), "{status}");
        // Bytes reach the destination untouched: no TLS is terminated here,
        // so clients see the real certificate.
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        proxy.stop().await;
    }

    /// Allows a name that resolves to loopback, but not loopback itself.
    fn loopback_name_policy() -> ProxyPolicy {
        let mut policy = ProxyPolicy::permissive();
        policy.egress_hosts_configured = true;
        policy.allowed_egress_hosts = HashSet::from(["app.loopback.test".to_owned()]);
        policy
    }

    #[tokio::test]
    async fn an_allowed_name_resolving_to_loopback_is_refused() {
        let backend = echo_server().await;
        let proxy = Proxy::start(HashMap::new(), loopback_name_policy(), None)
            .await
            .unwrap();
        let target = format!("app.loopback.test:{}", backend.port());

        let (_, status) = raw_connect(&proxy, &target).await;
        assert!(status.contains("403"), "{status}");

        let client = proxy_client(&proxy);
        let url = format!("http://{target}/");
        for request in [
            client.get(&url),
            client
                .get(&url)
                .header("connection", "upgrade")
                .header("upgrade", "websocket"),
        ] {
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body = response.text().await.unwrap();
            assert!(body.contains("proxy.address_not_allowed"), "{body}");
        }
        proxy.stop().await;
    }

    #[tokio::test]
    async fn a_name_resolving_to_loopback_works_when_the_address_is_allowed() {
        let backend = echo_server().await;
        let mut policy = loopback_name_policy();
        policy.allowed_egress_hosts.insert("127.0.0.1".to_owned());
        let proxy = Proxy::start(HashMap::new(), policy, None).await.unwrap();

        let target = format!("app.loopback.test:{}", backend.port());
        let (mut stream, status) = raw_connect(&proxy, &target).await;
        assert!(status.contains("200"), "{status}");
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0; 4];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping");
        proxy.stop().await;
    }

    #[tokio::test]
    async fn connect_to_a_credential_host_is_still_intercepted() {
        let backend = echo_server().await;
        let mut policy = ProxyPolicy::permissive();
        policy.secret_policies.insert(
            "TOKEN".to_owned(),
            SecretHttpPolicy::LegacyHosts(HashSet::from(["127.0.0.1".to_owned()])),
        );
        let proxy = Proxy::start(HashMap::new(), policy, None).await.unwrap();

        let (mut stream, status) = raw_connect(&proxy, &backend.to_string()).await;
        assert!(status.contains("200"), "{status}");
        // The proxy expects a TLS ClientHello, so plain bytes never reach the
        // echo server and the connection is closed instead.
        stream.write_all(b"ping").await.unwrap();
        let mut echoed = [0; 4];
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut echoed))
            .await
            .unwrap();
        assert!(!matches!(read, Ok(4) if &echoed == b"ping"));
        proxy.stop().await;
    }

    #[tokio::test]
    async fn connect_to_the_proxy_itself_is_refused() {
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();
        let own = proxy.child_env()["HTTP_PROXY"]
            .trim_start_matches("http://")
            .to_owned();
        let (_, status) = raw_connect(&proxy, &own).await;
        assert!(status.contains("508"), "{status}");
        proxy.stop().await;
    }

    #[tokio::test]
    async fn tunnels_an_http_upgrade_request() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|mut request: Request<Incoming>| async move {
                let upgraded = hyper::upgrade::on(&mut request);
                tokio::spawn(async move {
                    let upgraded = upgraded.await.unwrap();
                    let mut stream = TokioIo::new(upgraded);
                    let mut received = [0; 4];
                    stream.read_exact(&mut received).await.unwrap();
                    assert_eq!(&received, b"ping");
                    stream.write_all(b"pong").await.unwrap();
                });
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header("connection", "upgrade")
                        .header("upgrade", "websocket")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await
                .unwrap();
        });

        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();
        let proxy_address = proxy.child_env()["HTTP_PROXY"].trim_start_matches("http://");
        let stream = TcpStream::connect(proxy_address).await.unwrap();
        let (mut sender, connection) = client_http1::handshake(TokioIo::new(stream)).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.with_upgrades().await;
        });
        let request = Request::builder()
            .uri(format!("http://{backend}/ws"))
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let mut response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);

        let mut stream = TokioIo::new(hyper::upgrade::on(&mut response).await.unwrap());
        stream.write_all(b"ping").await.unwrap();
        let mut response = [0; 4];
        stream.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"pong");
        proxy.stop().await;
    }

    #[tokio::test]
    async fn forwards_a_json_request_body_without_modifying_it() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (body_sender, body) = oneshot::channel();
        let body_sender = Arc::new(Mutex::new(Some(body_sender)));
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(move |request: Request<Incoming>| {
                let body_sender = body_sender.clone();
                async move {
                    let bytes = request.into_body().collect().await.unwrap().to_bytes();
                    if let Some(sender) = body_sender.lock().unwrap().take() {
                        let _ = sender.send(bytes);
                    }
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                }
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();

        let payload = r#"{"model":"example","stream":true}"#;
        let response = proxy_client(&proxy)
            .post(format!("http://{address}/v1/chat"))
            .header(CONTENT_TYPE, "application/json")
            .body(payload)
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body.await.unwrap(), Bytes::from(payload));
        proxy.stop().await;
    }

    #[tokio::test]
    async fn streams_request_chunks_to_the_upstream_before_the_body_completes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (first_chunk_sender, first_chunk) = oneshot::channel();
        let first_chunk_sender = Arc::new(Mutex::new(Some(first_chunk_sender)));
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(move |request: Request<Incoming>| {
                let first_chunk_sender = first_chunk_sender.clone();
                async move {
                    let transfer_encoding = request
                        .headers()
                        .get(TRANSFER_ENCODING)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned);
                    let mut body = request.into_body().into_data_stream();
                    if let Some(Ok(chunk)) = body.next().await {
                        if let Some(sender) = first_chunk_sender.lock().unwrap().take() {
                            let _ = sender.send((transfer_encoding, chunk));
                        }
                    }
                    while body.next().await.is_some() {}
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                }
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();
        let client = proxy_client(&proxy);
        let body = stream::iter([Ok::<Bytes, std::io::Error>(Bytes::from_static(b"first"))]).chain(
            stream::once(async {
                sleep(Duration::from_millis(200)).await;
                Ok(Bytes::from_static(b"second"))
            }),
        );
        let request = tokio::spawn(async move {
            client
                .post(format!("http://{address}/upload"))
                .body(reqwest::Body::wrap_stream(body))
                .send()
                .await
                .unwrap()
        });

        let (transfer_encoding, first_chunk) = timeout(Duration::from_millis(100), first_chunk)
            .await
            .expect("the first chunk was buffered by the proxy")
            .unwrap();
        assert_eq!(transfer_encoding.as_deref(), Some("chunked"));
        assert_eq!(first_chunk, Bytes::from_static(b"first"));
        assert_eq!(request.await.unwrap().status(), StatusCode::OK);
        proxy.stop().await;
    }

    #[tokio::test]
    async fn streams_sse_response_chunks_without_waiting_for_completion() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|_: Request<Incoming>| async move {
                let events = stream::iter([Ok::<Bytes, Infallible>(Bytes::from_static(
                    b"data: first\n\n",
                ))])
                .chain(stream::once(async {
                    sleep(Duration::from_millis(200)).await;
                    Ok(Bytes::from_static(b"data: second\n\n"))
                }))
                .map(|chunk| chunk.map(Frame::data));
                Ok::<_, Infallible>(
                    Response::builder()
                        .header(CONTENT_TYPE, "text/event-stream")
                        .body(StreamBody::new(events))
                        .unwrap(),
                )
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/events"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.headers()[CONTENT_TYPE], "text/event-stream");
        assert_eq!(response.headers()[TRANSFER_ENCODING], "chunked");
        let mut events = response.bytes_stream();
        assert_eq!(
            timeout(Duration::from_millis(100), events.next())
                .await
                .expect("the first SSE event was buffered by the proxy")
                .unwrap()
                .unwrap(),
            Bytes::from_static(b"data: first\n\n")
        );
        assert_eq!(
            events.next().await.unwrap().unwrap(),
            Bytes::from_static(b"data: second\n\n")
        );
        proxy.stop().await;
    }

    #[tokio::test]
    async fn streams_large_request_and_response_bodies() {
        const CHUNK_SIZE: usize = 128 * 1024;
        const CHUNKS: usize = 64;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|request: Request<Incoming>| async move {
                let mut request_body = request.into_body().into_data_stream();
                let mut request_size = 0;
                while let Some(chunk) = request_body.next().await {
                    request_size += chunk.unwrap().len();
                }
                assert_eq!(request_size, CHUNK_SIZE * CHUNKS);
                let response = stream::unfold(0, |index| async move {
                    (index < CHUNKS).then(|| {
                        (
                            Ok::<Bytes, Infallible>(Bytes::from(vec![b'r'; CHUNK_SIZE])),
                            index + 1,
                        )
                    })
                })
                .map(|chunk| chunk.map(Frame::data));
                Ok::<_, Infallible>(Response::new(StreamBody::new(response)))
            });
            http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let proxy = Proxy::start(HashMap::new(), ProxyPolicy::permissive(), None)
            .await
            .unwrap();
        let request = stream::unfold(0, |index| async move {
            (index < CHUNKS).then(|| {
                (
                    Ok::<Bytes, std::io::Error>(Bytes::from(vec![b'q'; CHUNK_SIZE])),
                    index + 1,
                )
            })
        });

        let mut response = proxy_client(&proxy)
            .post(format!("http://{address}/large"))
            .body(reqwest::Body::wrap_stream(request))
            .send()
            .await
            .unwrap()
            .bytes_stream();
        let mut response_size = 0;
        while let Some(chunk) = response.next().await {
            response_size += chunk.unwrap().len();
        }
        assert_eq!(response_size, CHUNK_SIZE * CHUNKS);
        proxy.stop().await;
    }

    #[tokio::test]
    async fn rejects_and_audits_an_unknown_placeholder_without_recording_it() {
        let path =
            std::env::temp_dir().join(format!("stashbase-audit-test-{}.jsonl", Uuid::new_v4()));
        let audit_log = ProxyAuditLog {
            session_id: "session".to_owned(),
            profile: "coding".to_owned(),
            policy_fingerprint: "policy-fingerprint".to_owned(),
            profile_provenance: None,
            config_env_names: Arc::new(Vec::new()),
            routing: None,
            binding_sources: Arc::new(HashMap::new()),
            path: Arc::new(path.clone()),
            file: Arc::new(Mutex::new(
                OpenOptions::new()
                    .create_new(true)
                    .append(true)
                    .open(&path)
                    .unwrap(),
            )),
        };
        let proxy = Proxy::start(
            HashMap::from([("GH_TOKEN".to_owned(), "real-token".to_owned())]),
            ProxyPolicy::permissive(),
            Some(audit_log),
        )
        .await
        .unwrap();

        let response = proxy_client(&proxy)
            .get("http://127.0.0.1:1/")
            .header(AUTHORIZATION, "Bearer **STASHBASE_STALE_TOKEN**")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        proxy.stop().await;

        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("unknown_placeholder"));
        assert!(!content.contains("STASHBASE_STALE_TOKEN"));
        fs::remove_file(path).unwrap();
    }

    #[tokio::test]
    async fn rewrites_a_placeholder_in_a_configured_api_key_header() {
        let header_name = HeaderName::from_static("x-api-key");
        let (address, api_key) = start_backend_capturing(header_name.clone()).await;
        let proxy = Proxy::start(
            HashMap::from([("ANTHROPIC_API_KEY".to_owned(), "real-token".to_owned())]),
            ProxyPolicy {
                secret_policies: HashMap::from([(
                    "ANTHROPIC_API_KEY".to_owned(),
                    SecretHttpPolicy::LegacyHosts(HashSet::from(["127.0.0.1".to_owned()])),
                )]),
                secret_injections: HashMap::from([(
                    "ANTHROPIC_API_KEY".to_owned(),
                    SecretInjection {
                        header: header_name.to_string(),
                        value_template: "{value}".to_owned(),
                    },
                )]),
                allowed_egress_hosts: HashSet::new(),
                denied_hosts: HashSet::new(),
                denied_read_paths: Vec::new(),
                denied_write_paths: Vec::new(),
                allow_network_listeners: false,
                egress_hosts_configured: false,
                strict_deny: true,
                mcp_rules: Vec::new(),
                backend: SandboxBackend::Native,
                sandbox_image: None,
                sandbox_dockerfile: None,
                sandbox_memory: None,
                sandbox_cpus: None,
                worktree: false,
                worktree_resume: None,
                sandbox_isolated_paths: Vec::new(),
                workspace_extra_paths: Vec::new(),
                config_env: Default::default(),
                child_env_names: Default::default(),
                stdio_mcp_servers: Default::default(),
            },
            None,
        )
        .await
        .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/"))
            .header("x-api-key", "**STASHBASE_ANTHROPIC_API_KEY**")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(api_key.await.unwrap().as_deref(), Some("real-token"));
        proxy.stop().await;
    }

    #[tokio::test]
    async fn strict_policy_denies_unapproved_destinations_and_sets_node_environment() {
        let (address, _authorization) = start_backend().await;
        let proxy = Proxy::start(
            HashMap::from([("GH_TOKEN".to_owned(), "real-token".to_owned())]),
            ProxyPolicy {
                secret_policies: HashMap::from([(
                    "GH_TOKEN".to_owned(),
                    SecretHttpPolicy::LegacyHosts(HashSet::from(["api.github.com".to_owned()])),
                )]),
                secret_injections: HashMap::new(),
                allowed_egress_hosts: HashSet::new(),
                denied_hosts: HashSet::new(),
                denied_read_paths: Vec::new(),
                denied_write_paths: Vec::new(),
                allow_network_listeners: false,
                egress_hosts_configured: false,
                strict_deny: true,
                mcp_rules: Vec::new(),
                backend: SandboxBackend::Native,
                sandbox_image: None,
                sandbox_dockerfile: None,
                sandbox_memory: None,
                sandbox_cpus: None,
                worktree: false,
                worktree_resume: None,
                sandbox_isolated_paths: Vec::new(),
                workspace_extra_paths: Vec::new(),
                config_env: Default::default(),
                child_env_names: Default::default(),
                stdio_mcp_servers: Default::default(),
            },
            None,
        )
        .await
        .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/"))
            .header(AUTHORIZATION, "Bearer **STASHBASE_GH_TOKEN**")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(proxy.child_env()["NODE_USE_ENV_PROXY"], "1");
        assert!(std::path::Path::new(&proxy.child_env()["NODE_EXTRA_CA_CERTS"]).exists());
        proxy.stop().await;
    }

    #[tokio::test]
    async fn egress_only_host_is_forwarded_without_credential_injection() {
        let (address, authorization) = start_backend().await;
        let proxy = Proxy::start(
            HashMap::from([("GH_TOKEN".to_owned(), "real-token".to_owned())]),
            ProxyPolicy {
                secret_policies: HashMap::from([(
                    "GH_TOKEN".to_owned(),
                    SecretHttpPolicy::LegacyHosts(HashSet::from(["api.github.com".to_owned()])),
                )]),
                secret_injections: HashMap::new(),
                allowed_egress_hosts: HashSet::from(["127.0.0.1".to_owned()]),
                denied_hosts: HashSet::new(),
                denied_read_paths: Vec::new(),
                denied_write_paths: Vec::new(),
                allow_network_listeners: false,
                egress_hosts_configured: true,
                strict_deny: true,
                mcp_rules: Vec::new(),
                backend: SandboxBackend::Native,
                sandbox_image: None,
                sandbox_dockerfile: None,
                sandbox_memory: None,
                sandbox_cpus: None,
                worktree: false,
                worktree_resume: None,
                sandbox_isolated_paths: Vec::new(),
                workspace_extra_paths: Vec::new(),
                config_env: Default::default(),
                child_env_names: Default::default(),
                stdio_mcp_servers: Default::default(),
            },
            None,
        )
        .await
        .unwrap();

        let response = proxy_client(&proxy)
            .get(format!("http://{address}/"))
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(authorization.await.unwrap(), None);
        proxy.stop().await;
    }
}
