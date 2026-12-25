#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only Windows shares its table reads")
)]
mod batch;
#[cfg(target_os = "macos")]
mod darwin;
#[cfg(linux_host)]
mod linux;
#[cfg(any(windows, test))]
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only parsed in tests off Windows")
)]
mod mib;
#[cfg(windows)]
mod nsi;
pub mod procnet;
#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
use std::net::SocketAddr;

#[cfg(not(windows))]
use concord_common::{Network, ProcessInfo};

#[cfg(windows)]
pub(crate) use windows::Owners;

/// Whether an owner comes with the uid of its socket; mihomo refuses UID rules elsewhere
/// (`rules/common/uid.go::NewUid`).
pub const READS_UID: bool = cfg!(any(linux_host, target_os = "android"));

#[derive(Clone, Copy)]
enum Bound {
    Exactly,
    Wildcard,
}

/// A socket bound to the source address owns the flow over a wildcard one on the same port,
/// wherever either sits in the system's table.
fn closest_bind<T>(sockets: impl IntoIterator<Item = (Bound, T)>) -> Option<T> {
    let mut wildcard = None;
    for (bound, socket) in sockets {
        match bound {
            Bound::Exactly => return Some(socket),
            Bound::Wildcard => wildcard = wildcard.or(Some(socket)),
        }
    }
    wildcard
}

pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    tokio::task::spawn_blocking(work)
        .await
        .inspect_err(|err| tracing::warn!("process lookup task failed: {err}"))
        .ok()
}

/// Next buffer capacity for a kernel-sized table read: starts at `needed`, then at least
/// doubles on retry, returning `None` once the capacity cannot strictly grow within `max`.
#[cfg(any(target_os = "macos", windows, test))]
pub(crate) fn next_capacity(prev: usize, needed: usize, max: usize) -> Option<usize> {
    let next = needed.max(prev.saturating_mul(2)).min(max);
    (next > prev).then_some(next)
}

/// Blocking table scan, and `None` on Android where only the embedding app can answer.
#[cfg(not(windows))]
pub fn find_owner_blocking(network: Network, src: SocketAddr) -> Option<ProcessInfo> {
    #[cfg(target_os = "macos")]
    return darwin::find(network, src);
    #[cfg(linux_host)]
    return linux::find(network, src);
    #[cfg(not(any(target_os = "macos", linux_host)))]
    {
        let _ = (network, src);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_capacity_grows_monotonically_and_stops_at_max() {
        assert_eq!(next_capacity(0, 10, 100), Some(10));
        assert_eq!(next_capacity(10, 12, 100), Some(20));
        assert_eq!(next_capacity(20, 60, 100), Some(60));
        assert_eq!(next_capacity(60, 70, 100), Some(100));
        assert_eq!(next_capacity(100, 120, 100), None);
        assert_eq!(next_capacity(0, 0, 100), None);
    }
}
