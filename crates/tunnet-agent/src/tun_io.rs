use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Context;
use bytes::Bytes;
use iroh::endpoint::Connection;
use tun_rs::AsyncDevice;
#[cfg(not(target_os = "android"))]
use tun_rs::DeviceBuilder;
use tunnet_common::packet::{self, Packet};
use tunnet_common::policy::Direction;
use tunnet_core::direct::{
    AuthCache, EvalResult, FirewallEngine, PacketDirection, SpoofTracker, source_matches_peer,
};
use tunnet_core::{AclEngine, ConnPool, RoutingTable, iroh_pool::send_datagram};
use uuid::Uuid;

use crate::actors::dataplane::PublishedPlane;
use crate::metrics::AgentMetrics;
use crate::qos::{self, OutboundScheduler};

/// Datagrams taken from the connection per read.
///
/// `read_many_datagrams` drains its whole argument under one connection lock
/// hold, so an ingress burst costs one lock instead of one per packet. Sized to
/// hold a forwarding window at tunnel MTU without parking a large buffer on
/// every reader.
const INGRESS_BATCH: usize = 32;

/// Ask the app's `VpnService` to establish a tunnel, then adopt its descriptor.
///
/// The interface name is meaningless on Android (the framework names it `tunN`)
/// and addressing is applied by `VpnService.Builder`, so those parameters are
/// forwarded to the app rather than applied here.
///
/// `routes` matters here in a way it does not on other platforms. Desktop
/// installs per-peer routes into the kernel table itself, but on Android the
/// framework owns routing and accepts it only at `establish()` time, so the
/// destinations to capture must be declared up front.
#[cfg(target_os = "android")]
pub fn build_tun_multi(
    ifname: &str,
    addrs: &[std::net::Ipv4Addr],
    routes: &[ipnet::Ipv4Net],
    _prefix: u8,
    mtu: u16,
) -> anyhow::Result<AsyncDevice> {
    use std::os::fd::AsRawFd;

    use crate::platform::tun::{self, TunRequest};

    anyhow::ensure!(!addrs.is_empty(), "at least one local address required");
    anyhow::ensure!(
        !routes.is_empty(),
        "at least one route required: without one the tunnel captures nothing"
    );
    anyhow::ensure!(
        (576..=9000).contains(&mtu),
        "mtu {mtu} is outside 576..=9000"
    );

    let fd = tun::establish(TunRequest {
        addrs: addrs.to_vec(),
        routes: android_vpn_capture_routes(routes),
        dns: vec![tunnet_common::VirtualResolverEndpoint::IP],
        mtu,
        allow_ipv6_passthrough: true,
        inherit_underlying_metered: true,
    })?;
    // SAFETY: the descriptor is owned (detachFd on the JVM side) and valid;
    // Borrow for the call and only give up ownership once it succeeded: on
    // failure `fd` still owns the descriptor and closes on drop, where
    // `into_raw_fd()` up front would leak it and leave the framework tunnel
    // established with nothing reading it.
    let raw = fd.as_raw_fd();
    let dev = match unsafe { AsyncDevice::from_fd(raw) } {
        Ok(dev) => {
            std::mem::forget(fd);
            dev
        }
        Err(e) => return Err(e).context("adopt VpnService TUN descriptor"),
    };
    tracing::debug!(ifname, "TUN device adopted");
    Ok(dev)
}

/// Split-tunnel destinations for Android `VpnService`: overlay peer CIDRs
/// plus the in-TUN resolver host route. Default routes are dropped so iroh
/// relay/direct underlay stays on the OS table (no `VpnService.protect`).
#[cfg(any(target_os = "android", test))]
pub(crate) fn android_vpn_capture_routes(peer_cidrs: &[ipnet::Ipv4Net]) -> Vec<ipnet::Ipv4Net> {
    let dns = tunnet_common::VirtualResolverEndpoint::IP;
    let host = tunnet_common::VirtualResolverEndpoint::host_route();
    let mut out: Vec<_> = peer_cidrs
        .iter()
        .copied()
        .filter(|net| net.prefix_len() != 0)
        .collect();
    if !out.iter().any(|r| r.contains(&dns)) {
        out.push(host);
    }
    out
}

/// Name to request for the TUN device.
///
/// macOS only accepts `utun<N>`, so any other name (the default is
/// `tunnet0`) lets the kernel pick a free `utun` unit instead; callers read
/// the assigned name back from the device.
#[cfg(not(target_os = "android"))]
fn tun_name(ifname: &str) -> Option<&str> {
    if cfg!(target_os = "macos") && !ifname.starts_with("utun") {
        return None;
    }
    Some(ifname)
}

/// `routes` is unused here: desktop platforms install peer routes into the
/// kernel routing table separately, rather than declaring them on the device.
#[cfg(not(target_os = "android"))]
pub fn build_tun_multi(
    ifname: &str,
    addrs: &[std::net::Ipv4Addr],
    _routes: &[ipnet::Ipv4Net],
    prefix: u8,
    mtu: u16,
) -> anyhow::Result<AsyncDevice> {
    let first = addrs
        .first()
        .copied()
        .context("at least one local address required")?;
    let mut builder = DeviceBuilder::new().ipv4(first, prefix, None).mtu(mtu);
    if let Some(name) = tun_name(ifname) {
        builder = builder.name(name);
    }
    #[cfg(windows)]
    let builder = {
        let path = crate::wintun::materialize()?;
        builder
            .wintun_file(path.display().to_string())
            .wintun_log(true)
    };
    let dev = builder.build_async().context("build_async TUN device")?;
    for extra in addrs.iter().skip(1) {
        dev.add_address_v4(*extra, 32)
            .with_context(|| format!("add required TUN address {extra}/32"))?;
    }
    tracing::info!(addrs = ?addrs, prefix, mtu, "TUN device up");
    Ok(dev)
}

pub struct OutboundDeps {
    pub tun: Arc<AsyncDevice>,
    pub routes: RoutingTable,
    pub pool: ConnPool,
    pub acl: AclEngine,
    pub firewalls: HashMap<Uuid, FirewallEngine>,
    pub metrics: AgentMetrics,
    pub mtu: u16,
    pub in_tun_dns: Option<std::sync::Arc<tunnet_core::dns::InTun>>,
    #[cfg(feature = "ssh")]
    pub ssh_intercept: crate::ssh::SshIntercept,
}

fn drop_parse(metrics: &AgentMetrics, err: packet::ParseError) {
    metrics.dropped_inc(err.drop_reason());
}

fn require_ipv4<'a>(metrics: &AgentMetrics, pkt: Packet<'a>, inbound: bool) -> Option<Packet<'a>> {
    if pkt.ip.v4_src().is_none() {
        metrics.dropped_inc(if inbound {
            "ipv6_unsupported_in"
        } else {
            "ipv6_unsupported"
        });
        return None;
    }
    Some(pkt)
}

pub async fn run_outbound(deps: OutboundDeps) -> anyhow::Result<()> {
    let OutboundDeps {
        tun,
        routes,
        pool,
        acl,
        firewalls,
        metrics,
        mtu,
        in_tun_dns,
        #[cfg(feature = "ssh")]
        ssh_intercept,
    } = deps;

    let scheduler = OutboundScheduler::new(pool.clone(), metrics.clone(), mtu);

    let mut buf = vec![0u8; 65_536];
    tracing::info!("outbound TUN→iroh Byte-DRR loop started");
    loop {
        let n = tun.recv(&mut buf).await?;
        if n == 0 {
            continue;
        }
        let self_ip = acl.self_id.load().ip;
        #[cfg(feature = "ssh")]
        let _ = crate::ssh::rewrite_outbound(&mut buf[..n], &ssh_intercept);
        let packet = &buf[..n];
        let pkt = match packet::parse(packet) {
            Ok(p) => p,
            Err(e) => {
                drop_parse(&metrics, e);
                continue;
            }
        };
        let Some(pkt) = require_ipv4(&metrics, pkt, false) else {
            continue;
        };

        if let Some(dns) = &in_tun_dns
            && tunnet_core::dns::targets_virtual_resolver(&pkt)
        {
            let dns = dns.clone();
            let tun = tun.clone();
            let raw = packet.to_vec();
            tokio::spawn(async move {
                for reply in dns.handle(&raw).await {
                    let _ = tun.send(&reply).await;
                }
            });
            continue;
        }

        let dst = pkt.ip.v4_dst().unwrap();

        if routes.is_advertised_destination(&dst) {
            metrics.dropped_inc("local_subnet");
            continue;
        }

        let Some(peer) = routes.lookup_ip(&dst) else {
            metrics.dropped_inc("no_route");
            continue;
        };

        if peer.ip == self_ip {
            metrics.dropped_inc("self");
            continue;
        }

        if !acl.allow_packet(&peer.endpoint_hex, Direction::Outbound, &pkt) {
            metrics.dropped_inc("policy_deny");
            continue;
        }

        if let Some(fw) = firewalls.get(&peer.network_id) {
            match fw.evaluate(
                PacketDirection::Outbound,
                &pkt,
                Some(&peer.endpoint_hex),
                Some(&peer.hostname),
                Some(peer.network_id),
            ) {
                EvalResult::Allow => {}
                EvalResult::Deny => {
                    metrics.dropped_inc("fw_deny_out");
                    continue;
                }
                EvalResult::Reject { reply } => {
                    metrics.dropped_inc("fw_reject_out");
                    if !reply.is_empty() {
                        let _ = tun.send(&reply).await;
                    }
                    continue;
                }
            }
        }

        let class = qos::classify(&pkt, mtu);
        let payload = Bytes::copy_from_slice(packet);
        scheduler.enqueue(peer.endpoint, class, payload);
    }
}

pub struct InboundDeps {
    pub conn: Connection,
    pub tun: PublishedPlane,
    pub routes: RoutingTable,
    pub acl: AclEngine,
    pub firewalls: HashMap<Uuid, FirewallEngine>,
    pub spoofs: HashMap<Uuid, SpoofTracker>,
    pub pool: Option<ConnPool>,
    pub metrics: AgentMetrics,
    pub direct_auth: Option<AuthCache>,
    #[cfg(feature = "ssh")]
    pub ssh_intercept: crate::ssh::SshIntercept,
}

pub async fn serve_tunnel_connection(deps: InboundDeps) {
    let InboundDeps {
        conn,
        tun,
        routes,
        acl,
        firewalls,
        spoofs,
        pool,
        metrics,
        direct_auth,
        #[cfg(feature = "ssh")]
        ssh_intercept,
    } = deps;
    let remote_id = conn.remote_id();
    let remote_hex = format!("{remote_id}");
    tracing::info!(%remote_id, "peer connected");
    metrics.active_conns_inc();
    if let Some(p) = &pool {
        p.touch_peer(remote_id);
        if !p.adopt(remote_id, conn.clone()).await {
            tracing::debug!(%remote_id, "ingress conn lost tie-break; exiting reader");
            metrics.active_conns_dec();
            return;
        }
        if let Some(max) = conn.max_datagram_size() {
            tracing::debug!(%remote_id, max_datagram_size = max, "quic datagram limit");
        }
    }
    let inbound_network = direct_auth
        .as_ref()
        .and_then(|a| a.networks_for(&remote_hex).into_iter().next())
        .or_else(|| routes.lookup_endpoint(&remote_hex).map(|p| p.network_id));

    // Load the published generation once. Retain the device + its exact
    // cancellation token; never reacquire a global lock per packet and never
    // observe a newer generation.
    let Some(plane) = tun.load_full() else {
        return;
    };
    let device = plane.device.clone();
    let generation_cancel = plane.cancel.clone();
    // Pinned at reader start: this task never observes a newer generation.
    tracing::debug!(generation = plane.generation, %remote_id, "ingress reader pinned");

    let mut batch: [Bytes; INGRESS_BATCH] = std::array::from_fn(|_| Bytes::new());
    'read: loop {
        if generation_cancel.is_cancelled() {
            break;
        }
        // Cancellation first so BringDown promptly stops old readers.
        let received = tokio::select! {
            biased;
            _ = generation_cancel.cancelled() => break,
            res = conn.read_many_datagrams(&mut batch) => match res {
                Ok(n) => n,
                Err(e) => {
                    tracing::debug!(?e, "read_datagram closed");
                    break;
                }
            },
        };
        if generation_cancel.is_cancelled() {
            break;
        }
        // Release the previous round's datagrams before holding the new ones.
        batch[received..].fill(Bytes::new());
        for dg in &batch[..received] {
            #[allow(clippy::collapsible_if)]
            if let Some(p) = &pool {
                p.touch_peer(remote_id);
            }

            let pkt = match packet::parse(dg) {
                Ok(p) => p,
                Err(e) => {
                    drop_parse(&metrics, e);
                    continue;
                }
            };
            let Some(pkt) = require_ipv4(&metrics, pkt, true) else {
                continue;
            };
            let src = pkt.ip.v4_src().unwrap();

            let peer_info = inbound_network
                .and_then(|nid| routes.lookup_network_ip(nid, &src))
                .or_else(|| routes.lookup_endpoint(&remote_hex));

            if let Some(peer_info) = &peer_info
                && !source_matches_peer(src, peer_info.ip)
            {
                metrics.dropped_inc("antispoof");
                if let Some(nid) = inbound_network.or(Some(peer_info.network_id))
                    && let Some(tracker) = spoofs.get(&nid)
                    && tracker.record(&remote_hex)
                {
                    let counts = tracker.drain_window_counts();
                    for (peer, n) in counts {
                        tracing::warn!(
                            peer = %peer,
                            spoofed_packets = n,
                            "ingress anti-spoof drops in last window"
                        );
                    }
                }
                continue;
            }

            if !acl.allow_packet(&remote_hex, Direction::Inbound, &pkt) {
                metrics.dropped_inc("policy_deny_in");
                continue;
            }

            let peer_net = peer_info.as_ref().map(|p| p.network_id).or(inbound_network);
            if let Some(nid) = peer_net
                && let Some(fw) = firewalls.get(&nid)
            {
                match fw.evaluate(
                    PacketDirection::Inbound,
                    &pkt,
                    Some(&remote_hex),
                    peer_info.as_ref().map(|p| p.hostname.as_str()),
                    Some(nid),
                ) {
                    EvalResult::Allow => {}
                    EvalResult::Deny => {
                        metrics.dropped_inc("fw_deny_in");
                        continue;
                    }
                    EvalResult::Reject { reply } => {
                        metrics.dropped_inc("fw_reject_in");
                        if !reply.is_empty() {
                            let _ = send_datagram(&conn, reply).await;
                        }
                        continue;
                    }
                }
            }

            let n = dg.len() as u64;
            #[cfg(feature = "ssh")]
            // Generation already verified: device + token belong to the
            // generation loaded at reader start. Recheck cancellation
            // (not a lock) before the send so BringDown wins races.
            if generation_cancel.is_cancelled() {
                break 'read;
            }
            #[cfg(feature = "ssh")]
            let send_result = if crate::ssh::rewrite_inbound_needed(dg, &ssh_intercept) {
                let mut packet = dg.to_vec();
                let _ = crate::ssh::rewrite_inbound(&mut packet, &ssh_intercept);
                device.send(&packet).await
            } else {
                device.send(dg.as_ref()).await
            };
            #[cfg(not(feature = "ssh"))]
            let send_result = device.send(dg.as_ref()).await;
            if let Err(e) = send_result {
                tracing::warn!(?e, "tun send failed");
                metrics.dropped_inc("tun_send_failed");
                break 'read;
            }
            metrics.packets_inc("in");
            metrics.bytes_add("in", n);
            if let Some(p) = &pool {
                p.record_bytes_in(remote_id, n);
            }
        }
    }
    metrics.active_conns_dec();
    tracing::info!(%remote_id, "peer disconnected");
}

#[cfg(test)]
mod android_vpn_route_tests {
    use super::android_vpn_capture_routes;
    use std::net::Ipv4Addr;

    #[test]
    fn capture_routes_are_overlay_plus_virtual_dns_not_default() {
        let overlay: ipnet::Ipv4Net = "10.38.0.0/16".parse().unwrap();
        let routes = android_vpn_capture_routes(&[overlay]);
        assert!(routes.contains(&overlay));
        assert!(routes.contains(&tunnet_common::VirtualResolverEndpoint::host_route()));
        assert!(
            routes.iter().all(|r| r.prefix_len() != 0),
            "default route would swallow iroh underlay"
        );
        let public = Ipv4Addr::new(1, 1, 1, 1);
        let lan = Ipv4Addr::new(192, 168, 1, 20);
        assert!(!routes.iter().any(|r| r.contains(&public)));
        assert!(!routes.iter().any(|r| r.contains(&lan)));
        assert!(
            routes
                .iter()
                .any(|r| r.contains(&tunnet_common::VirtualResolverEndpoint::IP))
        );
    }

    #[test]
    fn default_peer_cidr_is_stripped() {
        let default: ipnet::Ipv4Net = "0.0.0.0/0".parse().unwrap();
        let overlay: ipnet::Ipv4Net = "10.9.0.0/16".parse().unwrap();
        let routes = android_vpn_capture_routes(&[default, overlay]);
        assert!(!routes.iter().any(|r| r.prefix_len() == 0));
        assert!(routes.contains(&overlay));
    }
}

#[cfg(all(test, not(target_os = "android")))]
mod tun_name_tests {
    use super::tun_name;

    #[test]
    fn requested_name_is_kept_unless_macos_rejects_it() {
        assert_eq!(tun_name("utun7"), Some("utun7"));
        let expected = if cfg!(target_os = "macos") {
            None
        } else {
            Some("tunnet0")
        };
        assert_eq!(tun_name("tunnet0"), expected);
    }
}
