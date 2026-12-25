use indexmap::IndexMap;

use super::quic::quic_ech_refusal;
use super::{R, server_tls, skip, user_list};
use crate::lenient::Fields;
use crate::listener::{Networks, TrustTunnelServer};

/// mihomo's `listener/inbound/trusttunnel.go` and `listener/trusttunnel/server.go:35-111`.
pub(super) fn trusttunnel_server(f: &mut Fields<'_>) -> R<TrustTunnelServer> {
    let mut users = IndexMap::new();
    for (name, password) in user_list(f, "users", |u| {
        Ok((u.req_string("username")?, u.req_string("password")?))
    })? {
        if name.contains(':') {
            let why = format!("username {name:?} has a colon, which ends a Basic username");
            f.note_skipped("users", &why);
        } else {
            users.insert(name, password);
        }
    }
    let missing = f.string("certificate")?.is_empty() || f.string("private-key")?.is_empty();
    let tls = if missing { None } else { server_tls(f)? };
    let Some(tls) = tls else {
        return skip("disallow using TrustTunnel without certificates config");
    };
    let named = f.strings("network")?;
    let has = |network: &str| {
        named
            .iter()
            .any(|name| name.to_ascii_lowercase().starts_with(network))
    };
    let networks = Networks {
        tcp: named.is_empty() || has("tcp"),
        udp: has("udp"),
    };
    if networks == Networks::default() {
        return skip(format!("network names neither tcp nor udp: {named:?}"));
    }
    if networks.udp
        && let Some(reason) = quic_ech_refusal(f)?
    {
        return skip(reason);
    }
    Ok(TrustTunnelServer {
        users,
        tls,
        networks,
        congestion: f.string("congestion-controller")?,
        cwnd: f.loose("cwnd", 0)?,
        bbr_profile: f.string("bbr-profile")?,
    })
}
