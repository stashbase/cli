//! Checks what an allowed hostname resolves to before the proxy connects.
//!
//! The profile allows hosts by name, but whoever controls a name's DNS picks
//! its addresses, and the proxy connects from outside the sandbox. Without
//! this check an allowed name could lead the agent to services on this
//! machine's loopback or to a cloud metadata endpoint. The name is resolved
//! once and the checked address is the one connected to, so a second DNS
//! answer can't differ.
//!
//! Private ranges (10/8, 192.168/16, ...) are left alone: allowing a company's
//! internal hostname is legitimate.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, RwLock},
};

use tokio::net::TcpStream;

use super::proxy::{policy_allows_connect, policy_denies_host, ProxyPolicy};

/// Every address of an allowed host is one the profile doesn't allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AddressDenied {
    host: String,
    address: IpAddr,
    reason: &'static str,
}

impl fmt::Display for AddressDenied {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Agent Proxy refused {}: it resolves to {}, {}",
            self.host, self.address, self.reason
        )
    }
}

impl std::error::Error for AddressDenied {}

impl AddressDenied {
    /// Finds the refusal in the error of a failed connection.
    pub(super) fn find<'a>(error: &'a (dyn std::error::Error + 'static)) -> Option<&'a Self> {
        let mut current = Some(error);
        while let Some(error) = current {
            if let Some(denied) = error.downcast_ref::<Self>() {
                return Some(denied);
            }
            // `io::Error::source` skips the error it wraps.
            if let Some(denied) = error
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .and_then(|inner| inner.downcast_ref::<Self>())
            {
                return Some(denied);
            }
            current = error.source();
        }
        None
    }
}

#[derive(Clone)]
pub(super) struct AddressGuard {
    policy: Arc<ProxyPolicy>,
    /// The local session file; `agent allow` records hosts next to it.
    session_path: Arc<RwLock<Option<PathBuf>>>,
}

impl AddressGuard {
    pub(super) fn new(policy: ProxyPolicy, session_path: Arc<RwLock<Option<PathBuf>>>) -> Self {
        Self {
            policy: Arc::new(policy),
            session_path,
        }
    }

    /// Connects to `host`, which the policy has already allowed by name.
    pub(super) async fn connect(&self, host: &str, port: u16) -> std::io::Result<TcpStream> {
        // An IP address was judged as written; there is nothing to resolve.
        if let Ok(ip) = host.parse::<IpAddr>() {
            return TcpStream::connect((ip, port)).await;
        }
        let addresses = self.lookup(host, port).await?;
        TcpStream::connect(addresses.as_slice()).await
    }

    async fn lookup(&self, host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
        let addresses = resolve(host, port).await?;
        self.filter(host, addresses)
            .map_err(|denied| std::io::Error::new(std::io::ErrorKind::PermissionDenied, denied))
    }

    fn filter(
        &self,
        host: &str,
        addresses: Vec<SocketAddr>,
    ) -> Result<Vec<SocketAddr>, AddressDenied> {
        let mut refused = None;
        let mut kept = Vec::new();
        for address in addresses {
            match self.refusal(host, address.ip()) {
                Some(reason) => {
                    refused.get_or_insert(AddressDenied {
                        host: host.to_owned(),
                        address: address.ip(),
                        reason,
                    });
                }
                None => kept.push(address),
            }
        }
        match refused {
            Some(denied) if kept.is_empty() => Err(denied),
            _ => Ok(kept),
        }
    }

    /// Why `host` may not lead to `ip`, or `None` when it may.
    fn refusal(&self, host: &str, ip: IpAddr) -> Option<&'static str> {
        let effective = embedded_ipv4(ip).map_or(ip, IpAddr::V4);
        let spellings = [ip.to_string(), effective.to_string()];
        if spellings
            .iter()
            .any(|spelling| policy_denies_host(&self.policy, spelling))
        {
            return Some("which the profile's deny_hosts blocks");
        }
        let reason = local_address_kind(effective)?;
        // Reaching the address by name is fine when the profile allows the
        // address itself, which includes `*` and profiles without egress rules.
        if spellings.iter().any(|spelling| self.allows(spelling)) {
            return None;
        }
        if effective.is_loopback() && (is_localhost_name(host) || self.allows("localhost")) {
            return None;
        }
        Some(reason)
    }

    fn allows(&self, host: &str) -> bool {
        !(self.policy.strict_deny || self.policy.egress_hosts_configured)
            || policy_allows_connect(&self.policy, host)
            || self
                .session_path
                .read()
                .ok()
                .and_then(|path| path.clone())
                .is_some_and(|path| {
                    crate::handlers::agent::sessions::session_allowed_hosts(&path)
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(host))
                })
    }
}

impl reqwest::dns::Resolve for AddressGuard {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let guard = self.clone();
        Box::pin(async move {
            // Port 0: the client fills in the one from the URL.
            let addresses = guard.lookup(name.as_str(), 0).await?;
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

async fn resolve(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    // Lets tests use a name for loopback without depending on real DNS.
    #[cfg(test)]
    if host.ends_with(".loopback.test") {
        return Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]);
    }
    Ok(tokio::net::lookup_host((host, port)).await?.collect())
}

fn is_localhost_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost")
}

/// Metadata endpoints outside the link-local ranges.
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(100, 100, 100, 200), // Alibaba Cloud
    Ipv4Addr::new(168, 63, 129, 16),   // Azure
    Ipv4Addr::new(192, 0, 0, 192),     // Oracle Cloud
];
const METADATA_V6: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254), // AWS
    Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),  // Google Cloud
    Ipv6Addr::new(0xfd00, 0xc1, 0, 0, 0, 0, 0xa9fe, 0xa9fe), // Oracle Cloud
];

fn local_address_kind(ip: IpAddr) -> Option<&'static str> {
    // Connecting to the unspecified address reaches this machine.
    if ip.is_loopback() || ip.is_unspecified() {
        return Some("an address of this machine that the profile doesn't allow");
    }
    let (link_local, metadata) = match ip {
        IpAddr::V4(ip) => (ip.is_link_local(), METADATA_V4.contains(&ip)),
        IpAddr::V6(ip) => (ip.is_unicast_link_local(), METADATA_V6.contains(&ip)),
    };
    (link_local || metadata)
        .then_some("a link-local or cloud metadata address that the profile doesn't allow")
}

/// The IPv4 address an IPv6 one stands for: IPv4-mapped, IPv4-compatible,
/// NAT64 (`64:ff9b::/96`) or 6to4 (`2002::/16`).
fn embedded_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V6(ip) = ip else {
        return None;
    };
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    let from = |high: u16, low: u16| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
    match ip.segments() {
        [0, 0, 0, 0, 0, 0 | 0xffff, high, low] => Some(from(high, low)),
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] => Some(from(high, low)),
        [0x2002, high, low, ..] => Some(from(high, low)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(egress: &[&str], denied: &[&str]) -> AddressGuard {
        let mut policy = ProxyPolicy::permissive();
        policy.egress_hosts_configured = true;
        policy.allowed_egress_hosts = egress.iter().map(|host| host.to_string()).collect();
        policy.denied_hosts = denied.iter().map(|host| host.to_string()).collect();
        AddressGuard::new(policy, Arc::new(RwLock::new(None)))
    }

    fn refused(guard: &AddressGuard, host: &str, ip: &str) -> bool {
        guard.refusal(host, ip.parse().unwrap()).is_some()
    }

    #[test]
    fn an_allowed_name_may_not_lead_to_local_or_metadata_addresses() {
        let guard = guard(&["*.example.com"], &[]);
        for ip in [
            "127.0.0.1",
            "127.8.8.8",
            "0.0.0.0",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "::1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
        ] {
            assert!(refused(&guard, "a.example.com", ip), "{ip}");
        }
    }

    #[test]
    fn public_and_private_addresses_are_left_alone() {
        let guard = guard(&["*.example.com"], &[]);
        for ip in [
            "93.184.216.34",
            "10.0.0.5",
            "192.168.1.10",
            "100.64.0.1",
            "0.250.250.254", // OrbStack's host.docker.internal
            "2606:4700::1111",
            "fd12:3456::1",
        ] {
            assert!(!refused(&guard, "a.example.com", ip), "{ip}");
        }
    }

    #[test]
    fn allowing_the_address_or_localhost_allows_reaching_it_by_name() {
        assert!(!refused(
            &guard(&["app.test", "127.0.0.1"], &[]),
            "app.test",
            "127.0.0.1"
        ));
        assert!(!refused(
            &guard(&["app.test", "localhost"], &[]),
            "app.test",
            "::1"
        ));
        assert!(!refused(&guard(&["*"], &[]), "app.test", "127.0.0.1"));
        let localhost = guard(&["localhost"], &[]);
        assert!(!refused(&localhost, "localhost", "127.0.0.1"));
        // `localhost` stands for loopback only.
        assert!(refused(&localhost, "localhost", "169.254.169.254"));
    }

    #[test]
    fn a_profile_without_egress_rules_is_not_restricted() {
        let guard = AddressGuard::new(ProxyPolicy::permissive(), Arc::new(RwLock::new(None)));
        assert!(!refused(&guard, "app.test", "127.0.0.1"));
    }

    #[test]
    fn a_denied_address_is_refused_by_name_too() {
        let guard = guard(&["*"], &["10.0.0.5", "127.0.0.1"]);
        assert!(refused(&guard, "a.example.com", "10.0.0.5"));
        assert!(refused(&guard, "a.example.com", "::ffff:10.0.0.5"));
        assert!(refused(&guard, "localhost", "127.0.0.1"));
        assert!(!refused(&guard, "a.example.com", "10.0.0.6"));
    }

    #[test]
    fn only_refused_addresses_are_dropped() {
        let guard = guard(&["a.example.com"], &[]);
        let local = SocketAddr::from(([127, 0, 0, 1], 443));
        let public = SocketAddr::from(([93, 184, 216, 34], 443));
        assert_eq!(
            guard.filter("a.example.com", vec![local, public]).unwrap(),
            vec![public]
        );
        assert!(guard.filter("a.example.com", vec![local]).is_err());
    }
}
