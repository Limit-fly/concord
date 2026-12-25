mod config;
mod control;
mod data;
mod keys;
mod link;
mod push;
mod reliable;
mod tls;
mod tunnel;
mod wire;
mod wrap;

#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::error::context;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
    Tasks, UdpIp,
};
use concord_config::proxy::{OpenVpnOpts, ProxyDef};

use self::config::Config;
use self::tunnel::Tunnel;
use crate::ctx::{BuildCtx, BuildError};
use crate::node::Egress;
use crate::session_slot::SessionSlot;
use crate::stack::net::{self, StackTunnel as _};
use crate::util::bounded;

pub(crate) struct Shared {
    info: OutboundInfo,
    egress: Egress,
    config: Arc<Config>,
    slot: SessionSlot<Tunnel>,
    tasks: Tasks,
}

struct OpenVpn {
    shared: Arc<Shared>,
}

impl Shared {
    /// The dial's own deadline, cut to `handshake-timeout` when the node sets one.
    fn timeout(&self, cx: &DialCx<'_>) -> Option<Duration> {
        match (cx.remaining(), self.config.handshake_timeout) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    async fn tunnel(&self, cx: &DialCx<'_>) -> io::Result<Arc<Tunnel>> {
        let limit = self.timeout(cx);
        self.slot
            .offer(
                cx,
                Tunnel::usable,
                async |cx| {
                    bounded(
                        limit,
                        Tunnel::connect(&self.config, cx, &self.egress, &self.tasks),
                    )
                    .await
                },
                |tunnel| tunnel.close(),
            )
            .await
            .map_err(|err| {
                if CoreError::of(&err).is_some() {
                    err
                } else {
                    context(err, "make OpenVPN handshake")
                }
            })
    }
}

#[async_trait]
impl Outbound for OpenVpn {
    fn info(&self) -> &OutboundInfo {
        &self.shared.info
    }

    fn underlay(&self) -> concord_common::Underlay<'_> {
        self.shared.egress.underlay()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        net::connect(self.shared.tunnel(cx).await?, cx, dst).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        net::associate(self.shared.tunnel(cx).await?, cx, hint).await
    }

    async fn resolve_udp(&self, cx: &DialCx<'_>, host: &str) -> Option<io::Result<UdpIp>> {
        if self.shared.config.dns.is_empty() {
            return None;
        }
        Some(net::resolve_udp(self.shared.tunnel(cx), cx, host).await)
    }

    fn reset_sessions(&self) {
        if let Some(tunnel) = self.shared.slot.reset() {
            tunnel.close();
        }
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &OpenVpnOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    Ok(Arc::new(construct(def, opts, ctx)?))
}

fn construct(def: &ProxyDef, opts: &OpenVpnOpts, ctx: &BuildCtx) -> Result<OpenVpn, BuildError> {
    let config = Config::new(opts, ctx.tcp_buffers)?;
    let egress = Egress::new(&def.name, &def.common);
    Ok(OpenVpn {
        shared: Arc::new(Shared {
            info: egress.info(OutboundKind::OpenVpn, &opts.server, opts.port, true),
            egress,
            config: Arc::new(config),
            slot: SessionSlot::default(),
            tasks: ctx.tasks.clone(),
        }),
    })
}
