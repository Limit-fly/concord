use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use concord_common::BoxStream;
use concord_group::Outbounds;
use concord_inbound::{TlsDialer, TlsFuture};
use concord_tls::{TlsConnector, TlsOptions, TrustStore};

use super::listeners::ListenerSet;
use super::tun::TunDevice;
use super::{Engine, Exclusive};
use crate::LifeTicket;
use crate::TunOwner;
use crate::apply::{Applied, listen_spec};
use crate::error::Failure;
use crate::ntp::{self, NtpSettings};

/// HTTP/1.1 client TLS dialer bound to one installed configuration's `TrustStore`.
pub(super) struct InboundTls(Arc<TlsConnector>);

impl InboundTls {
    pub(super) fn from_trust(trust: Arc<TrustStore>) -> Option<Arc<dyn TlsDialer>> {
        match TlsConnector::new(TlsOptions::default(), trust) {
            Ok(connector) => Some(Arc::new(Self(Arc::new(connector)))),
            Err(err) => {
                tracing::error!(
                    "inbound TLS connector unavailable for installed trust store: {err}"
                );
                None
            }
        }
    }
}

impl TlsDialer for InboundTls {
    fn connect(&self, stream: BoxStream, server_name: String) -> TlsFuture {
        let connector = self.0.clone();
        Box::pin(async move {
            Ok(Box::new(connector.connect(stream, &server_name).await?) as BoxStream)
        })
    }
}

impl Engine {
    /// `updateListeners`: nothing happens until the host has asked the core to run.
    pub(super) async fn reconcile_listeners(
        &self,
        listeners: &mut ListenerSet,
        tun: &mut TunDevice,
        applied: &Applied,
    ) {
        self.hand_over_listeners(listeners, applied).await;
        if self.is_running() && self.env.host.tun == TunOwner::Core {
            self.reconcile_tun(tun, applied).await;
        }
    }

    pub(super) async fn hand_over_listeners(&self, listeners: &mut ListenerSet, applied: &Applied) {
        if !self.is_running() {
            return;
        }
        let spec = listen_spec(&applied.general);
        let handler = Arc::new(self.env.tunnel.clone());
        let (tls, serving) = (applied.inbound_tls.clone(), self.env.proxy_tasks.tasks());
        listeners
            .hand_over(spec, &applied.inbounds, tls, handler, serving)
            .await;
    }

    pub(super) async fn plan_mesh_for_setup(
        &self,
        applied: &Applied,
    ) -> Result<concord_mesh::MeshPlan, concord_mesh::Stale> {
        let goal = match applied.mesh.clone() {
            None => concord_mesh::ReconcileGoal::Clear,
            Some(spec) if self.is_running() => concord_mesh::ReconcileGoal::EnsureRunning(spec),
            Some(spec) => concord_mesh::ReconcileGoal::ConfigureStopped(spec),
        };
        let plan = self.env.mesh.prepare(goal).await?;
        Ok(plan.with_inbound(concord_mesh::Inbound {
            ports: applied.peer_ports.clone(),
            handler: self.env.peer_handler.clone(),
        }))
    }

    pub(super) fn apply_mesh(plan: concord_mesh::MeshPlan) {
        if let concord_mesh::Committed::AppliedWithFault(reason) = plan.apply() {
            tracing::error!("[Tailscale] mesh config committed, its node did not: {reason}");
        }
    }

    /// Refused, with a warning, when the engine is not in a lifetime that admits it.
    pub async fn start_listeners(self: &Arc<Self>) {
        let started = match self.life_ticket() {
            Ok(ticket) => self.start_listeners_with(ticket, None).await,
            Err(err) => Err(err),
        };
        if let Err(err) = started {
            tracing::warn!("start listeners: {err}");
        }
    }

    pub async fn start_listeners_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        system_proxy: Option<SocketAddr>,
    ) -> Result<(), Failure> {
        let mut state = self.admitted(ticket).await?;
        state.listeners.set_system_proxy(system_proxy);
        let engine = Arc::clone(self);
        self.hand_over(async move {
            engine.start_admitted(&mut state).await;
            Ok(())
        })
        .await
    }

    pub(super) async fn start_admitted(&self, state: &mut Exclusive) {
        self.set_running(true);
        if let Some(applied) = &state.applied {
            if applied.mesh.is_some() {
                let _ = self
                    .env
                    .mesh
                    .reconcile(concord_mesh::ReconcileGoal::StartCurrent)
                    .await;
            } else {
                let _ = self
                    .env
                    .mesh
                    .reconcile(concord_mesh::ReconcileGoal::Clear)
                    .await;
            }
            self.reconcile_listeners(&mut state.listeners, &mut state.tun, applied)
                .await;
            self.sync_watchdog(applied);
        }
        self.reset_resolver_connections();
        self.route.reset();
        self.publish_standing();
    }

    pub async fn stop_listeners_with(self: &Arc<Self>, ticket: LifeTicket) -> Result<(), Failure> {
        let mut state = self.admitted(ticket).await?;
        let engine = Arc::clone(self);
        self.hand_over(async move {
            engine.stop_admitted(&mut state).await;
            drop(state);
            Ok(())
        })
        .await
    }

    pub(super) async fn stop_admitted(&self, state: &mut Exclusive) {
        self.memory.stop();
        self.env.mesh.halt();
        self.set_running(false);
        state.listeners.stop().await;
        if self.env.host.tun == TunOwner::Core {
            state.tun.close().await;
        }
        self.reset_resolver_connections();
        self.route.reset();
        self.env.mesh.drained().await;
        self.publish_standing();
    }

    pub(super) fn start_ntp(&self, applied: &Applied, outbounds: &Outbounds) {
        let ntp = &applied.ntp;
        if !ntp.enable || ntp.server.is_empty() || ntp.interval == 0 {
            return;
        }
        let mut write_to_system = ntp.write_to_system;
        if write_to_system && !self.env.host.can_set_clock {
            tracing::warn!(
                "ntp write-to-system ignored: {} does not let apps set the system time",
                self.env.host.platform.name()
            );
            write_to_system = false;
        }
        ntp::start(
            &self.own,
            NtpSettings {
                server: ntp.server.clone(),
                port: ntp.port,
                interval: Duration::from_secs(u64::from(ntp.interval) * 60),
                dialer_proxy: ntp.dialer_proxy.clone(),
                write_to_system,
            },
            outbounds.env(),
            self.env.clock.clone(),
            applied.stop.clone(),
        );
    }
}
