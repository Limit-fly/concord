use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use concord_common::{Change, CoreOptions, Origin};
use concord_config::general::General;

use super::{Engine, Exclusive, Outcome};
use crate::LifeTicket;
use crate::accepted::{GeneralPatch, TunPatch};
use crate::apply::Applied;
use crate::error::Failure;

#[derive(Default)]
pub struct UpdateRequest {
    pub general: GeneralPatch,
    /// `user:pass`; empty clears it.
    pub host_credential: Option<String>,
    pub options: Option<CoreOptions>,
    /// Where a host's controller listens; only saved here, the controller is the host's.
    pub controller: crate::accepted::ControllerPatch,
}

impl From<GeneralPatch> for UpdateRequest {
    fn from(general: GeneralPatch) -> Self {
        UpdateRequest {
            general,
            ..UpdateRequest::default()
        }
    }
}

/// Sets what `patch` changes of a config's general settings and TUN, as a patch and a replay
/// of patches both do. The `geox-url` links are the resources' to set.
pub(crate) fn assign(
    general: &mut General,
    tun: &mut concord_config::tun::TunConfig,
    patch: &GeneralPatch,
) {
    let GeneralPatch {
        tun: tun_patch,
        allow_lan,
        bind_address,
        lan_allowed_ips,
        lan_disallowed_ips,
        mixed_port,
        find_process_mode,
        mode,
        log_level,
        ipv6,
        tcp_concurrent,
        unified_delay,
        authentication,
        geo_auto_update,
        geo_update_interval,
        geox_url: _,
    } = patch;
    if let Some(TunPatch {
        enable,
        device,
        auto_route,
    }) = tun_patch
    {
        tun.enable = *enable;
        if let Some(auto_route) = auto_route {
            tun.auto_route = *auto_route;
        }
        if let Some(device) = device {
            tun.device.clone_from(device);
        }
    }
    let set = |value: &Option<bool>, into: &mut bool| {
        if let Some(value) = value {
            *into = *value;
        }
    };
    set(allow_lan, &mut general.allow_lan);
    set(ipv6, &mut general.ipv6);
    set(tcp_concurrent, &mut general.tcp_concurrent);
    set(unified_delay, &mut general.unified_delay);
    set(geo_auto_update, &mut general.geo_auto_update);
    if let Some(bind) = bind_address {
        general.bind_address.clone_from(bind);
    }
    if let Some(allowed) = lan_allowed_ips {
        general.lan_allowed_ips.clone_from(allowed);
    }
    if let Some(disallowed) = lan_disallowed_ips {
        general.lan_disallowed_ips.clone_from(disallowed);
    }
    if let Some(port) = mixed_port {
        general.mixed_port = *port;
    }
    if let Some(mode) = find_process_mode {
        general.find_process_mode = *mode;
    }
    if let Some(mode) = mode {
        general.mode = *mode;
    }
    if let Some(level) = log_level {
        general.log_level = *level;
    }
    if let Some(lines) = authentication {
        general.authentication = lines
            .iter()
            .filter_map(|line| line.split_once(':'))
            .map(|(user, pass)| concord_config::general::Credential {
                user: user.to_string(),
                pass: pass.to_string(),
            })
            .collect();
    }
    if let Some(hours) = geo_update_interval.and_then(|hours| u32::try_from(hours).ok()) {
        general.geo_update_interval = hours;
    }
}

/// `current` with what `options` sets: an empty test URL or a zero timeout, and an absent
/// watchdog value, keep what `current` has.
pub(crate) fn merge_onto(mut current: CoreOptions, options: &CoreOptions) -> CoreOptions {
    if options.test_url.is_some() {
        current.test_url.clone_from(&options.test_url);
    }
    if options.delay_test_timeout != 0 {
        current.delay_test_timeout = options.delay_test_timeout;
    }
    current.skip_cert_verify = options.skip_cert_verify;
    current.mitm_capture = options.mitm_capture;
    current.mitm_trusted_ca.clone_from(&options.mitm_trusted_ca);
    if options.memory_watchdog.is_some() {
        current.memory_watchdog = options.memory_watchdog;
    }
    if options.memory_limit.is_some() {
        current.memory_limit = options.memory_limit;
    }
    if options.memory_safety_margin.is_some() {
        current.memory_safety_margin = options.memory_safety_margin;
    }
    if options.memory_report_only.is_some() {
        current.memory_report_only = options.memory_report_only;
    }
    current
}

impl Engine {
    fn commit_init_home(&self, home: Arc<concord_platform::HomeDir>, sdk: i32) {
        self.shared.geo.set_home(home.clone());
        self.shared.geo.reopen();
        self.shared.geo.store.set_dir(home.root());
        home.reclaim();
        self.life.initialized(sdk);
    }

    async fn start_mitm(
        &self,
        home: Arc<concord_platform::HomeDir>,
    ) -> Result<Arc<concord_platform::HomeDir>, Failure> {
        if let Some(current) = self.home()
            && same_directory(current.root(), home.root())
        {
            if !current.same_access(&home) {
                return Err(Failure::core(
                    "cannot re-initialize same home directory with a different access policy",
                ));
            }
            return Ok(current);
        }
        self.mitm
            .start(
                &home,
                &self.shared.tunnel,
                self.shared.proxy_tasks.tasks(),
                &self.pressure,
                &self.shared.host.resources,
                self.is_running(),
            )
            .await?;
        if let Some(hooks) = self.mitm.script_hooks() {
            self.shared.scripts.set(hooks);
        }
        Ok(home)
    }

    /// The caller holds the config guard, so no commit runs across the switch of home.
    pub(super) async fn run_init_switch(
        &self,
        mut home: concord_platform::HomeDir,
        sdk: i32,
    ) -> Result<(), Failure> {
        home.validate_root()?;
        let previous = self.home();
        let home = self.start_mitm(Arc::new(home)).await?;
        if previous.is_none_or(|previous| !Arc::ptr_eq(&previous, &home)) {
            self.selected_file.close().await;
        }
        // Before the first init this engine has no TUN, and later ones remove their own rules.
        if !self.is_initialized() {
            concord_tun::remove_stale_redirect().await;
        }
        self.commit_init_home(home, sdk);
        Ok(())
    }

    pub fn set_cli_watchdog_options(&self, options: &concord_common::CoreOptions) {
        self.cli_watchdog
            .store(Arc::new(concord_common::CoreOptions {
                memory_watchdog: options.memory_watchdog,
                memory_limit: options.memory_limit,
                memory_safety_margin: options.memory_safety_margin,
                memory_report_only: options.memory_report_only,
                ..Default::default()
            }));
    }

    pub(super) fn merge_options(
        &self,
        options: &concord_common::CoreOptions,
    ) -> concord_common::CoreOptions {
        merge_onto((**self.shared.options.current.load()).clone(), options)
    }

    /// Installs what an apply does not publish with its MITM section.
    pub(super) fn install_merged_options(&self, merged: concord_common::CoreOptions) {
        self.mitm.set_capture(merged.mitm_capture);
        self.shared.options.current.store(Arc::new(merged));
    }

    /// Hands the watchdog over around the install, as a reload does: the one in force never
    /// samples once options it was not started from are in.
    fn patch_options(&self, options: &concord_common::CoreOptions, applied: &Applied) {
        let merged = self.merge_options(options);
        let config = self
            .is_running()
            .then(|| self.watchdog_config_for_options(&merged, applied));
        let watchdog = self.watchdog.prepare(config);
        self.watchdog.retire(&watchdog);
        self.mitm.set_trusted_ca(merged.mitm_trusted_ca.clone());
        self.install_merged_options(merged);
        self.watchdog.start(watchdog);
    }

    pub(super) fn watchdog_config_for_options(
        &self,
        options: &concord_common::CoreOptions,
        applied: &Applied,
    ) -> crate::oom::WatchdogConfig {
        crate::oom::WatchdogConfig::from_sources(
            options,
            &self.cli_watchdog.load(),
            &applied.general,
        )
    }

    pub(super) fn watchdog_config_for(&self, applied: &Applied) -> crate::oom::WatchdogConfig {
        self.watchdog_config_for_options(&self.shared.options.current.load(), applied)
    }

    pub(super) fn sync_watchdog(&self, applied: &Applied) {
        let config = self.is_running().then(|| self.watchdog_config_for(applied));
        self.watchdog.apply(config);
    }

    pub async fn update(self: &Arc<Self>, request: UpdateRequest) -> Result<(), Failure> {
        self.update_as(Origin::Host, request).await.map(|_| ())
    }

    pub(crate) async fn update_as(
        self: &Arc<Self>,
        origin: Origin,
        request: UpdateRequest,
    ) -> Result<u64, Failure> {
        let ticket = self.life_ticket()?;
        self.update_with(ticket, origin, request, None).await
    }

    /// Returns the change it made, or the last change when it made none. Once the request is
    /// read, the update is the commit task's: a caller that goes away leaves it to finish.
    pub async fn update_with(
        self: &Arc<Self>,
        ticket: LifeTicket,
        origin: Origin,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<u64, Failure> {
        let mut state = self.admitted(ticket).await?;
        if state.applied.is_none() {
            return Err(Failure::core("config is not applied"));
        }
        let mut request = request;
        request.general.geox_url = crate::resources::GeoUrls::changes(&request.general.geox_url);
        let engine = Arc::clone(self);
        self.hand_over(async move {
            let committed = engine
                .commit_update(&mut state, origin, request, on_committed)
                .await;
            engine.publish_standing();
            drop(state);
            committed
        })
        .await
    }

    /// Checks `next` and saves what `request` changes in the home the config in force was accepted
    /// in; refused or not saved, nothing changes. `next` takes the controller this leaves in force.
    async fn save_update(
        &self,
        next: &mut Applied,
        request: &UpdateRequest,
    ) -> Result<(), Failure> {
        let withheld = super::setup::withheld(next.recipe.as_deref());
        if withheld && next.patch.tun_on() {
            return Err(Failure::HostEffectsOff);
        }
        let mut accepted = self.accepted.lock().await;
        let saved = accepted.as_ref().map(|target| {
            let mut header = target.header.clone();
            let settings = &mut header.settings;
            settings.general = next.patch.clone();
            if let Some(options) = &request.options {
                settings.options = CoreOptions {
                    mitm_trusted_ca: None,
                    ..merge_onto(settings.options.clone(), options)
                };
            }
            request.controller.fold(&mut settings.controller);
            header
        });
        let listens = saved
            .as_ref()
            .and_then(|header| header.settings.controller.listens());
        if withheld && listens.is_some() {
            return Err(Failure::HostEffectsOff);
        }
        let controller = match saved.as_ref().filter(|_| request.controller.touches()) {
            Some(_) => listens.map_or("", |(address, _)| address),
            None => &next.general.external_controller,
        };
        super::peer_ports::refuse_own_ports(next, controller)?;
        if let (Some(target), Some(header)) = (accepted.as_mut(), saved) {
            target.commit(header).await?;
            if request.controller.touches() {
                (target.header.settings.controller.clone()).listen_in(&mut next.general);
            }
        }
        Ok(())
    }

    async fn commit_update(
        &self,
        state: &mut Exclusive,
        origin: Origin,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> Result<u64, Failure> {
        let applied = state.applied.as_ref();
        let mut next = applied.expect("checked before hand-over").clone();
        assign(&mut next.general, &mut next.tun, &request.general);
        next.patch.merge(&request.general);
        match self.save_update(&mut next, &request).await {
            Ok(()) => {}
            Err(Failure::HostEffectsOff) => return Err(Failure::HostEffectsOff),
            Err(failure) => {
                if let Some(on_committed) = on_committed {
                    on_committed(Outcome::Failed(&failure));
                }
                return Err(failure);
            }
        }
        Ok(self
            .install_update(state, origin, next, request, on_committed)
            .await)
    }

    async fn install_update(
        &self,
        state: &mut Exclusive,
        origin: Origin,
        mut next: Applied,
        request: UpdateRequest,
        on_committed: Option<super::OnCommitted>,
    ) -> u64 {
        let old = state.applied.as_ref().expect("checked before hand-over");
        let before = self.settings(old);
        let (mode, ipv6) = (old.general.mode, old.general.ipv6);
        let general = &next.general;
        let mut live = self.shared.tunnel.live();
        if request.general.find_process_mode.is_some() {
            live.find_process_mode = general.find_process_mode;
        }
        if request.general.mode.is_some() {
            live.mode = general.mode;
        }
        self.shared.tunnel.set_live(live);
        if request.general.unified_delay.is_some() {
            self.shared
                .options
                .unified_delay
                .store(general.unified_delay, Ordering::Relaxed);
        }
        if let Some(runtime) = self.runtime() {
            runtime.dns.set_ipv6(general.ipv6);
            runtime
                .outbounds
                .set_dial_flags(general.tcp_concurrent, general.ipv6);
        }
        if let Some(line) = request.host_credential {
            state.host_credential = concord_inbound::parse_credential(&line);
        }
        match &request.options {
            Some(options) => self.patch_options(options, &next),
            None => self.sync_watchdog(&next),
        }
        self.reconcile_listeners(&mut state.tun, &next, &state.host_credential)
            .await;
        // The fault is the service's to report; what was asked for stays saved.
        let tun_on = request.general.tun.as_ref().is_some_and(|tun| tun.enable);
        if tun_on && self.tun_fault().is_some() {
            next.tun.enable = false;
        }
        let general = &next.general;
        let urls = (**self.shared.geo.urls.load()).clone();
        let urls = urls.with(&request.general.geox_url);
        self.shared.geo.urls.store(Arc::new(urls));
        self.shared.geo.sync_auto(
            general.geo_auto_update,
            general.geo_update_interval,
            self.shared.fetcher.clone(),
        );
        if general.ipv6 != ipv6 {
            self.route.reset();
        } else if general.mode != mode {
            self.route.moved();
        }
        // The controller takes what the patch left in force before the patch is announced.
        if let Some(on_committed) = on_committed {
            on_committed(Outcome::Installed {
                general,
                external_ui: next.external_ui.as_ref(),
            });
        }
        let changed = before != self.settings(&next);
        let mut seq = self.intent.lock().await;
        let applied = state.applied.insert(next);
        if changed {
            // `publish_change` gives the change the next `seq`.
            let general = Box::new(self.general_view(applied, *seq + 1));
            self.publish_change(&mut seq, origin, Change::General(general));
        }
        *seq
    }
}

/// Whether an [`UpdateRequest`] takes a URL under this `geox-url` key.
pub fn is_geox_key(key: &str) -> bool {
    crate::resources::GeoUrls::default().set(key, String::new())
}

/// Whether `a` and `b` are one home: one directory under one access policy, as an init
/// tells them apart.
pub(crate) fn same_home(a: &concord_platform::HomeDir, b: &concord_platform::HomeDir) -> bool {
    same_directory(a.root(), b.root()) && a.same_access(b)
}

/// Whether the two paths lead to one directory, however each is spelled: a second resource
/// store on a directory would sweep the files of the first.
fn same_directory(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    let identity = |dir: &Path| {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir).map(|meta| (meta.dev(), meta.ino()))
    };
    #[cfg(not(unix))]
    let identity = |dir: &Path| std::fs::canonicalize(dir);
    a == b || matches!((identity(a), identity(b)), (Ok(a), Ok(b)) if a == b)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::same_directory;

    /// A firmlink, like a bind mount, keeps its own canonical path.
    #[test]
    fn a_directory_is_known_by_its_identity_whatever_its_path() {
        // Not under `TMPDIR`, which may already be spelled through the firmlink.
        let dir = tempfile::tempdir_in("/private/tmp").unwrap();
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let mut firmlink = std::ffi::OsString::from("/System/Volumes/Data");
        firmlink.push(&canonical);
        let firmlink = std::path::PathBuf::from(firmlink);
        assert_ne!(std::fs::canonicalize(&firmlink).unwrap(), canonical);
        assert!(same_directory(&canonical, &firmlink));
        assert!(!same_directory(&canonical, &canonical.join("new")));
    }
}
