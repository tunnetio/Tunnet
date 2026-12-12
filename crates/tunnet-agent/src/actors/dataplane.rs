//! `DataPlaneActor`: single owner of TUN/dataplane lifecycle.
//!
//! The actor is the only writer of [`PublishedDataPlane`]; packet hot paths
//! load an immutable generation once and never touch an async mutex.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwapOption;
use kameo::actor::{Actor, ActorRef, WeakActorRef};
use kameo::error::{ActorStopReason, Infallible};
use kameo::message::{Context, Message};
use tun_rs::AsyncDevice;
use tunnet_common::DnsConfig;
use tunnet_common::local_api::LocalEvent;
use tunnet_core::CoreNode;
use tunnet_core::local_api::{DataPlaneControl, DataPlaneStatusSnapshot};
#[cfg(not(target_os = "android"))]
use uuid::Uuid;

use super::routes::RouteActor;
#[cfg(not(target_os = "android"))]
use super::routes::{ApplyDesiredRoutes, ClearRoutes, GetKernelRoutes};
use crate::metrics::AgentMetrics;
use crate::system_dns::DnsController;
#[cfg(not(target_os = "android"))]
use crate::system_routes::desired_from_membership;

/// Immutable generation published by `DataPlaneActor`.
///
/// Readers load once, retain `device`, and exit when `cancel` fires.
/// A new TUN publishes a fresh generation; an old reader can never observe a
/// new device because it holds the old `Arc` + old token only.
pub struct PublishedDataPlane {
    /// Monotonic generation: readers pin the generation loaded at start and
    /// never observe a newer device.
    pub generation: u64,
    pub device: Arc<AsyncDevice>,
    pub cancel: tokio_util::sync::CancellationToken,
}

pub type PublishedPlane = Arc<ArcSwapOption<PublishedDataPlane>>;

pub fn new_published_plane() -> PublishedPlane {
    Arc::new(ArcSwapOption::empty())
}

// ---------------------------------------------------------------------------
// Config / errors
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct DataPlaneActorConfig {
    pub ifname: String,
    pub local_addrs: Vec<Ipv4Addr>,
    /// Peer ranges of the joined networks. Android must declare the traffic it
    /// captures when the tunnel is established; desktop routes peers itself.
    pub peer_cidrs: Vec<ipnet::Ipv4Net>,
    pub mtu: u16,
    pub dns_cfg: DnsConfig,
    pub dns: Option<Arc<DnsController>>,
    pub is_direct: bool,
    #[cfg(not(target_os = "android"))]
    pub network_id: Uuid,
    #[cfg(not(target_os = "android"))]
    pub underlay_hosts: Vec<Ipv4Addr>,
    #[cfg(feature = "ssh")]
    pub ssh_intercept: crate::ssh::SshIntercept,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum DataPlaneError {
    #[error("TUN build failed: {0}")]
    Tun(String),
    #[cfg(not(target_os = "android"))]
    #[error("route reconcile failed: {0}")]
    Routes(String),
    #[error("PeerDNS failed: {0}")]
    Dns(String),
    #[error("Direct network conflict: {0}")]
    Conflict(String),
}

#[derive(Clone)]
pub struct DataPlaneActorArgs {
    pub config: DataPlaneActorConfig,
    pub node: CoreNode,
    pub metrics: AgentMetrics,
    pub peer_dns_active: Arc<AtomicBool>,
    pub events: tokio::sync::broadcast::Sender<LocalEvent>,
    pub route_actor: ActorRef<RouteActor>,
    pub published: PublishedPlane,
    pub status: DataPlaneStatusSnapshot,
    /// Ingress reader registry: aborted on BringDown alongside generation
    /// cancellation (defense in depth; readers also observe the token).
    pub ingress: crate::ingress::IngressRegistry,
    /// Start in up state (initial plane already published by bootstrap).
    pub initially_up: bool,
    pub initial_generation: u64,
    /// Reconstruct the up state after a supervised restart: `on_start` issues
    /// an internal BringUp rebuilt from durable state (snapshot cache), so a
    /// restarted incarnation never inherits leaked state yet recovers service.
    /// BringUp failure is logged, never a crash (no restart storm).
    pub auto_up: bool,
}

// ---------------------------------------------------------------------------
// Actor
// ---------------------------------------------------------------------------

pub struct DataPlaneActor {
    cfg: DataPlaneActorConfig,
    node: CoreNode,
    metrics: AgentMetrics,
    peer_dns_active: Arc<AtomicBool>,
    events: tokio::sync::broadcast::Sender<LocalEvent>,
    #[cfg_attr(target_os = "android", allow(dead_code))]
    route_actor: ActorRef<RouteActor>,
    published: PublishedPlane,
    status: DataPlaneStatusSnapshot,
    ingress: crate::ingress::IngressRegistry,
    up: bool,
    generation: u64,
    outbound: Option<tokio::task::JoinHandle<()>>,
    generation_cancel: Option<tokio_util::sync::CancellationToken>,
    dns_task: Option<tokio::task::JoinHandle<()>>,
    in_tun_dns: Option<std::sync::Arc<tunnet_core::dns::InTun>>,
    tun_if_index: Option<u32>,
}

impl Actor for DataPlaneActor {
    type Args = DataPlaneActorArgs;
    type Error = Infallible;

    async fn on_start(args: Self::Args, actor_ref: ActorRef<Self>) -> Result<Self, Self::Error> {
        let auto_up = args.auto_up;
        let this = Self {
            up: args.initially_up,
            generation: args.initial_generation,
            cfg: args.config,
            node: args.node,
            metrics: args.metrics,
            peer_dns_active: args.peer_dns_active,
            events: args.events,
            route_actor: args.route_actor,
            published: args.published,
            status: args.status,
            ingress: args.ingress,
            outbound: None,
            generation_cancel: None,
            dns_task: None,
            in_tun_dns: None,
            tun_if_index: None,
        };
        if auto_up {
            // Reconstruct service after (re)start from durable state.
            // try_send avoids a bounded self-tell deadlock during on_start.
            let _ = actor_ref.tell(BringUpSelf).try_send();
        }
        Ok(this)
    }

    async fn on_stop(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        _reason: ActorStopReason,
    ) -> Result<(), Self::Error> {
        // Best-effort deterministic teardown; never hang shutdown. Runs after
        // failure too, so a restarted incarnation never inherits leaked
        // external state (all teardown steps are idempotent).
        let _ = self.teardown().await;
        Ok(())
    }
}

impl DataPlaneActor {
    async fn direct_conflicts(&self) -> Vec<tunnet_core::direct::NetworkConflict> {
        #[cfg(target_os = "android")]
        {
            crate::conflict::check_direct_conflicts_with_routes(&self.node, &self.metrics, &[], &[])
        }
        #[cfg(not(target_os = "android"))]
        {
            let (kernel, owned) = self
                .route_actor
                .ask(GetKernelRoutes)
                .await
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "kernel route snapshot unavailable; checking interfaces only");
                    (Vec::new(), Vec::new())
                });
            crate::conflict::check_direct_conflicts_with_routes(
                &self.node,
                &self.metrics,
                &kernel,
                &owned,
            )
        }
    }

    #[cfg(not(target_os = "android"))]
    fn desired_routes(&self) -> crate::system_routes::DesiredRoutes {
        let mut desired = if self.cfg.is_direct {
            let peer_ips: Vec<Ipv4Addr> = self.node.routes.peers().iter().map(|p| p.ip).collect();
            crate::system_routes::desired_direct(
                &self.cfg.ifname,
                &peer_ips,
                &self.cfg.underlay_hosts,
            )
        } else {
            let (remote_subnets, profile, has_exit) =
                route_snapshot(&self.node, self.cfg.is_direct, self.cfg.network_id);
            let first = self
                .cfg
                .local_addrs
                .first()
                .copied()
                .unwrap_or(std::net::Ipv4Addr::LOCALHOST);
            desired_from_membership(
                &self.cfg.ifname,
                &profile,
                first,
                32,
                &remote_subnets,
                has_exit,
                &self.cfg.underlay_hosts,
            )
        };
        if let Some(index) = self.tun_if_index {
            desired.tun_if_index = Some(index);
        }
        desired
    }

    #[cfg(not(target_os = "android"))]
    async fn reconcile_routes(&self) -> Result<(), DataPlaneError> {
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.route_actor.ask(ApplyDesiredRoutes {
                desired: self.desired_routes(),
                version: crate::actors::ControlVersion::Local,
            }),
        )
        .await
        .map_err(|_| DataPlaneError::Routes("route apply timed out".into()))?
        .map_err(|error| DataPlaneError::Routes(error.to_string()))
    }

    async fn teardown(&mut self) {
        // Withdraw published generation first so new readers stop.
        self.published.store(None);
        if let Some(cancel) = self.generation_cancel.take() {
            cancel.cancel();
        }
        if let Some(outbound) = self.outbound.take() {
            outbound.abort();
        }
        if let Some(dns_task) = self.dns_task.take() {
            dns_task.abort();
        }
        self.in_tun_dns = None;
        // Close tunnel connections so old ingress readers exit.
        self.node.tunnel_pool.close_all().await;
        #[cfg(not(target_os = "android"))]
        {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                self.route_actor.ask(ClearRoutes),
            )
            .await;
        }
        crate::forward::teardown_exit_nat();
        if let Some(dns) = self.cfg.dns.clone() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let _ = tokio::task::spawn_blocking(move || dns.restore()).await;
            })
            .await;
        }
        self.peer_dns_active.store(false, Ordering::SeqCst);
        self.tun_if_index = None;
        self.up = false;
        self.status.set_up(false);
    }

    async fn do_bring_up(
        &mut self,
        self_ref: kameo::actor::WeakActorRef<Self>,
    ) -> Result<(), DataPlaneError> {
        if self.up {
            return Ok(());
        }
        let conflicts = self.direct_conflicts().await;
        if !conflicts.is_empty() {
            return Err(DataPlaneError::Conflict(format!(
                "{} conflict(s)",
                conflicts.len()
            )));
        }
        let resolver = tunnet_core::dns::Resolver::new(self.node.routes.clone(), &self.cfg.dns_cfg)
            .map_err(|error| DataPlaneError::Dns(format!("{error:#}")))?;
        self.in_tun_dns = Some(tunnet_core::dns::InTun::new(resolver.clone()));
        if self.cfg.dns.is_some() {
            match tunnet_core::dns::listen_udp(tunnet_core::dns::bind_addr(), resolver).await {
                Ok(task) => self.dns_task = Some(task),
                Err(error) => {
                    self.teardown().await;
                    return Err(DataPlaneError::Dns(format!("{error:#}")));
                }
            }
        }
        let result = self.do_bring_up_mutating(self_ref).await;
        if result.is_err() {
            self.teardown().await;
        }
        result
    }

    async fn do_bring_up_mutating(
        &mut self,
        self_ref: kameo::actor::WeakActorRef<Self>,
    ) -> Result<(), DataPlaneError> {
        let tun = Arc::new(
            crate::tun_io::build_tun_multi(
                &self.cfg.ifname,
                &self.cfg.local_addrs,
                &self.cfg.peer_cidrs,
                32,
                self.cfg.mtu,
            )
            .map_err(|e| DataPlaneError::Tun(format!("{e:#}")))?,
        );
        #[cfg(not(target_os = "android"))]
        {
            self.tun_if_index = tun.if_index().ok();
        }
        crate::system_firewall::configure(&self.cfg.ifname);

        let generation = self.generation.wrapping_add(1);
        let cancel = tokio_util::sync::CancellationToken::new();
        self.published.store(Some(Arc::new(PublishedDataPlane {
            generation,
            device: tun.clone(),
            cancel: cancel.clone(),
        })));
        self.generation_cancel = Some(cancel);

        // OS DNS work stays off the actor executor thread. Probe the
        // host-local endpoint before switching OS DNS toward it.
        let dns_active = match self.cfg.dns.clone() {
            Some(dns) => {
                let ifname = self.cfg.ifname.clone();
                let endpoint = tunnet_common::LocalResolverEndpoint::default();
                let resolver_ip = endpoint.ip;
                let suffix = self.cfg.dns_cfg.suffix.clone();
                let worker = dns.clone();
                match tokio::task::spawn_blocking(move || {
                    worker.apply(&ifname, resolver_ip, &suffix)
                })
                .await
                {
                    Ok(Ok(())) => dns.is_active(),
                    Ok(Err(e)) => {
                        return Err(DataPlaneError::Dns(format!("OS configuration: {e}")));
                    }
                    Err(e) => return Err(DataPlaneError::Dns(format!("configuration task: {e}"))),
                }
            }
            None => true,
        };
        self.peer_dns_active.store(dns_active, Ordering::SeqCst);

        // Reconcile routes via RouteActor (one-way ask, bounded timeout).
        // Direct uses exact /32 peer routes; Managed uses subnet snapshots.
        // Android captures those destinations on VpnService.Builder instead.
        #[cfg(not(target_os = "android"))]
        self.reconcile_routes().await?;
        crate::forward::ensure_exit_nat(self.node.routes.is_exit_node());

        let firewalls: std::collections::HashMap<_, _> = self
            .node
            .direct
            .iter()
            .map(|(id, rt)| (*id, rt.firewall.clone()))
            .collect();
        // The outbound loop's unexpected end is abnormal: report it so
        // supervision restarts us. Shutdown ends it via abort (the
        // generation token is already cancelled then, so no report fires).
        let exit_gen = self
            .generation_cancel
            .clone()
            .expect("generation token published above");
        let exit_weak = self_ref.clone();
        let outbound = crate::dataplane::spawn_outbound(crate::dataplane::OutboundSpawn {
            tun,
            routes: self.node.routes.clone(),
            pool: self.node.tunnel_pool.clone(),
            acl: self.node.acl.clone(),
            firewalls,
            metrics: self.metrics.clone(),
            mtu: self.cfg.mtu,
            in_tun_dns: self.in_tun_dns.clone(),
            #[cfg(feature = "ssh")]
            ssh_intercept: self.cfg.ssh_intercept.clone(),
            on_unexpected_end: Box::new(move || {
                if !exit_gen.is_cancelled()
                    && let Some(actor) = exit_weak.upgrade()
                {
                    let _ = actor.tell(OutboundExited).try_send();
                }
            }),
        });
        self.outbound = Some(outbound);
        self.generation = generation;
        self.up = true;
        self.status.set_up(true);
        let _ = self.events.send(LocalEvent::DataPlaneChanged { up: true });
        tracing::info!("data plane up");
        Ok(())
    }

    async fn do_bring_down(&mut self) -> Result<(), DataPlaneError> {
        if !self.up
            && self.published.load().is_none()
            && self.dns_task.is_none()
            && self.in_tun_dns.is_none()
        {
            return Ok(());
        }
        // Stop ingress readers first (registry abort), then withdraw the
        // generation (token cancellation) in teardown. Both are idempotent;
        // readers also self-remove from the registry on exit.
        self.ingress.abort_all();
        self.teardown().await;
        let _ = self.events.send(LocalEvent::DataPlaneChanged { up: false });
        tracing::info!("data plane down");
        Ok(())
    }
}

#[cfg(not(target_os = "android"))]
fn route_snapshot(
    node: &CoreNode,
    is_direct: bool,
    network_id: Uuid,
) -> (Vec<ipnet::Ipv4Net>, tunnet_common::DeviceProfile, bool) {
    if is_direct {
        return (vec![], tunnet_common::DeviceProfile::default(), false);
    }
    if let Some(snap) = tunnet_core::state::load_snapshot_cache(&node.paths)
        && let Some(m) = snap.memberships.iter().find(|m| m.network_id == network_id)
    {
        let remote_subnets: Vec<ipnet::Ipv4Net> = m
            .subnet_routes
            .iter()
            .filter(|r| r.via_endpoint_id != node.identity.endpoint_id_hex())
            .map(|r| r.cidr)
            .collect();
        let has_exit = m.device_profile.exit_node_endpoint_id.is_some();
        return (remote_subnets, m.device_profile.clone(), has_exit);
    }
    (vec![], tunnet_common::DeviceProfile::default(), false)
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

pub struct BringUp;
pub struct BringDown;

/// Routes from an accepted managed snapshot. Control doesn't own the device,
/// so the data plane adds its live interface and underlay escape hosts and
/// applies them only while up; while down, bring-up reads the snapshot cache.
/// Failures are logged, not returned: an `Err` reply to a `tell` would stop
/// the actor.
pub struct ApplyMembershipRoutes {
    pub remote_subnets: Vec<ipnet::Ipv4Net>,
    pub profile: tunnet_common::DeviceProfile,
    pub version: u64,
}

impl Message<ApplyMembershipRoutes> for DataPlaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: ApplyMembershipRoutes, _ctx: &mut Context<Self, Self::Reply>) {
        #[cfg(not(target_os = "android"))]
        if self.up && !self.cfg.is_direct {
            let has_exit = msg.profile.exit_node_endpoint_id.is_some();
            let first = self
                .cfg
                .local_addrs
                .first()
                .copied()
                .unwrap_or(std::net::Ipv4Addr::LOCALHOST);
            let mut desired = desired_from_membership(
                &self.cfg.ifname,
                &msg.profile,
                first,
                32,
                &msg.remote_subnets,
                has_exit,
                &self.cfg.underlay_hosts,
            );
            if let Some(index) = self.tun_if_index {
                desired.tun_if_index = Some(index);
            }
            let applied = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                self.route_actor.ask(ApplyDesiredRoutes {
                    desired,
                    version: crate::actors::ControlVersion::Snapshot(msg.version),
                }),
            )
            .await;
            match applied {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::warn!(%error, "membership route apply failed"),
                Err(_) => tracing::warn!("membership route apply timed out"),
            }
        }
        #[cfg(target_os = "android")]
        let _ = msg;
    }
}
pub struct GetStatus;
pub struct ShutdownPlane;
pub struct ReconcileDirectState;

#[derive(Debug, Clone, kameo::Reply)]
#[allow(dead_code)]
pub struct DataPlaneStatus {
    pub up: bool,
    pub generation: u64,
}

impl Message<BringUp> for DataPlaneActor {
    type Reply = Result<(), DataPlaneError>;

    async fn handle(&mut self, _msg: BringUp, ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        let weak = ctx.actor_ref().downgrade();
        self.do_bring_up(weak).await
    }
}

/// Internal reconstruction after (re)start. Failure is logged, never a crash:
/// a broken TUN at boot must not spin the supervision restart budget.
struct BringUpSelf;

impl Message<BringUpSelf> for DataPlaneActor {
    type Reply = ();

    async fn handle(&mut self, _msg: BringUpSelf, ctx: &mut Context<Self, Self::Reply>) {
        let weak = ctx.actor_ref().downgrade();
        if let Err(e) = self.do_bring_up(weak).await {
            tracing::error!(error = %e, "automatic dataplane bring-up failed; awaiting explicit BringUp");
        }
    }
}

/// The owned outbound loop ended without generation cancellation. Abnormal:
/// supervision must restart us (fresh generation is published on BringUp).
struct OutboundExited;

impl Message<OutboundExited> for DataPlaneActor {
    type Reply = ();

    async fn handle(&mut self, _msg: OutboundExited, _ctx: &mut Context<Self, Self::Reply>) {
        panic!("outbound TUN loop unexpectedly terminated");
    }
}

impl Message<BringDown> for DataPlaneActor {
    type Reply = Result<(), DataPlaneError>;

    async fn handle(
        &mut self,
        _msg: BringDown,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        // Ingress readers stop via the generation token (they hold that exact
        // generation's cancellation) plus pool close; the registry self-cleans
        // finished readers.
        self.do_bring_down().await
    }
}

impl Message<ReconcileDirectState> for DataPlaneActor {
    type Reply = Result<(), DataPlaneError>;

    async fn handle(
        &mut self,
        _msg: ReconcileDirectState,
        ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if !self.cfg.is_direct {
            return Ok(());
        }
        if self
            .dns_task
            .as_ref()
            .is_some_and(|task| task.is_finished())
        {
            tracing::error!("PeerDNS exited; withdrawing dataplane and DNS lease");
            self.do_bring_down().await?;
        }
        let conflicts = self.direct_conflicts().await;
        if !conflicts.is_empty() {
            if self.up {
                self.do_bring_down().await?;
            }
            return Err(DataPlaneError::Conflict(format!(
                "{} conflict(s)",
                conflicts.len()
            )));
        }
        if self.up {
            #[cfg(not(target_os = "android"))]
            {
                self.reconcile_routes().await
            }
            #[cfg(target_os = "android")]
            {
                Ok(())
            }
        } else {
            self.do_bring_up(ctx.actor_ref().downgrade()).await
        }
    }
}

impl Message<GetStatus> for DataPlaneActor {
    type Reply = DataPlaneStatus;

    async fn handle(
        &mut self,
        _msg: GetStatus,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        DataPlaneStatus {
            up: self.up,
            generation: self.generation,
        }
    }
}

impl Message<ShutdownPlane> for DataPlaneActor {
    type Reply = ();

    async fn handle(&mut self, _msg: ShutdownPlane, ctx: &mut Context<Self, Self::Reply>) {
        let _ = self.do_bring_down().await;
        ctx.stop();
    }
}

/// Test-only failure injection: panics inside the handler so supervision
/// restarts the actor (proves panic isolation without killing the process).
#[cfg(test)]
pub struct FailNow;

#[cfg(test)]
impl Message<FailNow> for DataPlaneActor {
    type Reply = ();

    async fn handle(&mut self, _msg: FailNow, _ctx: &mut Context<Self, Self::Reply>) {
        panic!("injected test failure");
    }
}

// ---------------------------------------------------------------------------
// Kameo-free Local API control (agent side)
// ---------------------------------------------------------------------------

/// `DataPlaneControl` implemented with a Kameo actor. Lives in the agent so
/// `tunnet-core` never depends on Kameo. Reads use the atomic snapshot.
#[derive(Clone)]
pub struct ActorDataPlaneControl {
    status: DataPlaneStatusSnapshot,
    actor: ActorRef<DataPlaneActor>,
}

impl ActorDataPlaneControl {
    pub fn new(status: DataPlaneStatusSnapshot, actor: ActorRef<DataPlaneActor>) -> Self {
        Self { status, actor }
    }
}

#[async_trait::async_trait]
impl DataPlaneControl for ActorDataPlaneControl {
    fn is_up(&self) -> bool {
        self.status.is_up()
    }

    async fn bring_up(&self) -> Result<(), String> {
        // Kameo flattens `Result` replies into the `ask` error channel.
        tokio::time::timeout(std::time::Duration::from_secs(30), self.actor.ask(BringUp))
            .await
            .map_err(|_| "data plane bring-up timed out".to_string())?
            .map_err(|e| format!("data plane bring-up failed: {e}"))
    }

    async fn bring_down(&self) -> Result<(), String> {
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            self.actor.ask(BringDown),
        )
        .await
        .map_err(|_| "data plane bring-down timed out".to_string())?
        .map_err(|e| format!("data plane bring-down failed: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actors::routes::{RouteActor, RouteActorArgs};
    use crate::actors::supervisor::GetDataPlaneChildren;
    use crate::actors::test_support::{test_metrics, test_node};
    use kameo::actor::Spawn;

    fn test_args(node: CoreNode) -> DataPlaneActorArgs {
        let (events_tx, _) = tokio::sync::broadcast::channel(4);
        // Route actor ref unused on the down-path; wire a real one lazily.
        let route = RouteActor::spawn_with_mailbox(
            RouteActorArgs,
            kameo::mailbox::bounded(crate::actors::ROUTE_MAILBOX),
        );
        DataPlaneActorArgs {
            config: DataPlaneActorConfig {
                ifname: "tunnet-test-down".into(),
                local_addrs: vec!["10.9.0.1".parse().unwrap()],
                peer_cidrs: vec!["10.9.0.0/16".parse().unwrap()],
                mtu: 1280,
                dns_cfg: tunnet_common::DnsConfig::default(),
                dns: None,
                is_direct: true,
                #[cfg(not(target_os = "android"))]
                network_id: Uuid::nil(),
                #[cfg(not(target_os = "android"))]
                underlay_hosts: vec![],
                #[cfg(feature = "ssh")]
                ssh_intercept: crate::ssh::SshIntercept::new(),
            },
            node,
            metrics: test_metrics(),
            peer_dns_active: Arc::new(AtomicBool::new(false)),
            events: events_tx,
            route_actor: route,
            published: new_published_plane(),
            status: DataPlaneStatusSnapshot::new(false),
            ingress: crate::ingress::IngressRegistry::new(),
            initially_up: false,
            initial_generation: 0,
            // Tests drive BringUp explicitly; no background reconstruction.
            auto_up: false,
        }
    }

    /// Membership routes while the plane is down must not touch routes or
    /// bring it up; the next bring-up reads the snapshot cache.
    #[tokio::test]
    async fn membership_routes_wait_while_down() {
        let (node, _tmp) = test_node().await;
        let mut args = test_args(node);
        args.config.is_direct = false;
        let actor = DataPlaneActor::spawn_with_mailbox(
            args,
            kameo::mailbox::bounded(crate::actors::DATAPLANE_MAILBOX),
        );
        actor.wait_for_startup().await;
        actor
            .ask(ApplyMembershipRoutes {
                remote_subnets: vec!["10.20.0.0/16".parse().unwrap()],
                profile: Default::default(),
                version: 1,
            })
            .await
            .expect("no-op while down");
        let status: DataPlaneStatus = actor.ask(GetStatus).await.expect("status");
        assert!(!status.up);
        actor.stop_gracefully().await.expect("stop");
    }

    #[tokio::test]
    async fn bring_down_is_idempotent() {
        let (node, _tmp) = test_node().await;
        let actor = DataPlaneActor::spawn_with_mailbox(
            test_args(node),
            kameo::mailbox::bounded(crate::actors::DATAPLANE_MAILBOX),
        );
        actor.wait_for_startup().await;
        // Kameo flattens `Result` replies: `ask` yields a single `Result`.
        actor.ask(BringDown).await.expect("down");
        actor.ask(BringDown).await.expect("down");
        let status: DataPlaneStatus = actor.ask(GetStatus).await.expect("status");
        assert!(!status.up);
        assert_eq!(status.generation, 0);
        actor.stop_gracefully().await.expect("stop");
        actor.wait_for_shutdown().await;
    }

    #[tokio::test]
    async fn concurrent_bring_down_calls_serialize() {
        let (node, _tmp) = test_node().await;
        let actor = DataPlaneActor::spawn_with_mailbox(
            test_args(node),
            kameo::mailbox::bounded(crate::actors::DATAPLANE_MAILBOX),
        );
        actor.wait_for_startup().await;
        let mut handles = Vec::new();
        for _ in 0..8 {
            let a = actor.clone();
            handles.push(tokio::spawn(async move {
                a.ask(BringDown).await.expect("down");
            }));
        }
        for h in handles {
            tokio::time::timeout(std::time::Duration::from_secs(10), h)
                .await
                .expect("join")
                .expect("task");
        }
        let status: DataPlaneStatus = actor.ask(GetStatus).await.expect("status");
        assert!(!status.up);
        actor.stop_gracefully().await.expect("stop");
        actor.wait_for_shutdown().await;
    }

    #[tokio::test]
    async fn bring_up_failure_or_cycle_leaves_no_residue() {
        use crate::actors::routes::GetRouteStatus;
        use std::sync::atomic::Ordering;

        let (node, _tmp) = test_node().await;
        let mut args = test_args(node);
        args.config.ifname = "tunnet-test-ifname-that-cannot-exist-0123456789-abcdef".into();
        let published = args.published.clone();
        let status_snapshot = args.status.clone();
        let peer_dns = args.peer_dns_active.clone();
        let route = args.route_actor.clone();
        let actor = DataPlaneActor::spawn_with_mailbox(
            args,
            kameo::mailbox::bounded(crate::actors::DATAPLANE_MAILBOX),
        );
        actor.wait_for_startup().await;
        let res = tokio::time::timeout(std::time::Duration::from_secs(120), actor.ask(BringUp))
            .await
            .expect("BringUp must not hang");
        if res.is_err() {
            let status: DataPlaneStatus = actor.ask(GetStatus).await.expect("status");
            assert!(!status.up);
            assert_eq!(status.generation, 0);
            assert!(published.load_full().is_none());
            assert!(!status_snapshot.is_up());
            assert!(!peer_dns.load(Ordering::SeqCst));
        } else {
            let status: DataPlaneStatus = actor.ask(GetStatus).await.expect("status");
            assert!(status.up);
            assert_eq!(status.generation, 1);
            assert!(published.load_full().is_some());
            assert!(status_snapshot.is_up());
            actor.ask(BringDown).await.expect("down");
            let status: DataPlaneStatus = actor.ask(GetStatus).await.expect("status");
            assert!(!status.up);
            assert!(published.load_full().is_none());
            assert!(!status_snapshot.is_up());
            assert!(!peer_dns.load(Ordering::SeqCst));
        }
        let routes: crate::actors::routes::RouteStatus =
            route.ask(GetRouteStatus).await.expect("routes");
        assert!(routes.owned.is_empty());
        actor.ask(BringDown).await.expect("down");
        actor.stop_gracefully().await.expect("stop");
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            actor.wait_for_shutdown(),
        )
        .await
        .expect("shutdown drain");
    }

    #[tokio::test]
    async fn supervised_restart_reconstructs_valid_state() {
        use crate::actors::supervisor::{DataPlaneSupervisor, DataPlaneSupervisorArgs};
        use kameo::supervision::{RestartPolicy, SupervisionStrategy};

        struct Parent;
        impl Actor for Parent {
            type Args = ();
            type Error = Infallible;
            async fn on_start(
                _args: Self::Args,
                _actor_ref: ActorRef<Self>,
            ) -> Result<Self, Self::Error> {
                Ok(Parent)
            }
            fn supervision_strategy() -> SupervisionStrategy {
                SupervisionStrategy::OneForOne
            }
        }

        let (node, _tmp) = test_node().await;
        let (events_tx, _) = tokio::sync::broadcast::channel(4);
        let dp_args = DataPlaneSupervisorArgs {
            route_args: RouteActorArgs,
            dataplane_config: DataPlaneActorConfig {
                ifname: "tunnet-test-down".into(),
                local_addrs: vec!["10.9.0.1".parse().unwrap()],
                peer_cidrs: vec!["10.9.0.0/16".parse().unwrap()],
                mtu: 1280,
                dns_cfg: tunnet_common::DnsConfig::default(),
                dns: None,
                is_direct: true,
                #[cfg(not(target_os = "android"))]
                network_id: Uuid::nil(),
                #[cfg(not(target_os = "android"))]
                underlay_hosts: vec![],
                #[cfg(feature = "ssh")]
                ssh_intercept: crate::ssh::SshIntercept::new(),
            },
            node,
            metrics: test_metrics(),
            peer_dns_active: Arc::new(AtomicBool::new(false)),
            events: events_tx,
            published: new_published_plane(),
            status: DataPlaneStatusSnapshot::new(false),
            ingress: crate::ingress::IngressRegistry::new(),
            initially_up: false,
            initial_generation: 0,
            // Tests drive BringUp explicitly; no background reconstruction.
            auto_up: false,
        };
        let parent = Parent::spawn(());
        parent.wait_for_startup().await;
        // NOTE: Transient, not Permanent. Permanent restarts on Normal exits
        // too (kameo links.rs should_restart), so stop_gracefully() below
        // would restart instead of stopping and wait_for_shutdown() would
        // hang forever. Production uses Transient for the same reason.
        let sup = DataPlaneSupervisor::supervise(&parent, dp_args)
            .restart_policy(RestartPolicy::Transient)
            .spawn()
            .await;
        sup.wait_for_startup().await;
        let children: crate::actors::supervisor::DataPlaneChildren =
            sup.ask(GetDataPlaneChildren).await.expect("children");
        let dp = children.dataplane_actor.expect("dataplane");
        // Injected panic: supervisor must restart the child in place and the
        // fresh incarnation must answer with valid (down) state. The test
        // process itself must survive (panic isolation).
        let _ = dp.tell(FailNow).send().await;
        let restarted = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                if let Ok(status) = dp.ask(GetStatus).await
                    && !status.up
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await;
        restarted.expect("dataplane did not restart after injected panic");
        // Bounded shutdown waits: a hang here must fail the test, never
        // block CI forever.
        let _ = sup.stop_gracefully().await;
        tokio::time::timeout(std::time::Duration::from_secs(15), sup.wait_for_shutdown())
            .await
            .expect("supervisor shutdown drain");
        let _ = parent.stop_gracefully().await;
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            parent.wait_for_shutdown(),
        )
        .await
        .expect("parent shutdown drain");
    }
}
