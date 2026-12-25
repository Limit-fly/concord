//! A setup's commit. Each stage takes the one before it, config guard included, and `save` is
//! the last that can fail: once what a config is accepted as is saved, it goes in force.

use std::sync::Arc;

use concord_common::sync::lock;
use concord_common::{Change, CoreOptions, Origin};
use concord_group::SelectionStore;
use concord_platform::HomeDir;
use concord_tunnel::{Runtime, TunnelStatus};
use tokio::sync::OwnedMutexGuard;
use tokio_util::sync::CancellationToken;

use super::mitm::{PostCommitWork, PreparedApply};
use super::setup::{HeldTarget, Save};
use super::{Engine, Exclusive, OnCommitted, Outcome};
use crate::accepted::{Durable, Header, Target};
use crate::apply::Built;
use crate::error::Failure;
use crate::oom::WatchdogPlan;

/// What a setup saves and puts in force, made under the config guard. Dropped, it changes nothing.
pub(super) struct Prepared {
    pub(super) state: OwnedMutexGuard<Exclusive>,
    pub(super) home: Arc<HomeDir>,
    pub(super) origin: Origin,
    pub(super) options: CoreOptions,
    pub(super) selections: Arc<SelectionStore>,
    pub(super) built: Built,
    pub(super) mitm: PreparedApply,
    pub(super) save: Save,
    pub(super) target: Option<Target>,
    /// A replay's hold on the target, taken before it read the header it installs.
    pub(super) held: Option<HeldTarget>,
    pub(super) host_credential: Option<String>,
    pub(super) on_committed: Option<OnCommitted>,
}

struct Saved {
    setup: Prepared,
    steps: Steps,
}

struct Steps {
    mesh: concord_mesh::MeshPlan,
    watchdog: WatchdogPlan,
    /// Held until the config is announced, so no pick is saved onto the target it replaces.
    accepted: HeldTarget,
    durable: Option<(Durable, Header)>,
}

struct Live {
    state: OwnedMutexGuard<Exclusive>,
    home: Arc<HomeDir>,
    selections: Arc<SelectionStore>,
    runtime: Arc<Runtime>,
    outbounds: Arc<concord_group::Outbounds>,
    rule_providers: Arc<crate::resources::RuleProviders>,
    deferred_geo: Vec<concord_rules::geo::GeoFile>,
    durable: Option<(Durable, Header)>,
    retiring: Option<CancellationToken>,
    mitm: PostCommitWork,
}

impl Prepared {
    async fn save(mut self, engine: &Engine) -> Result<Saved, Failure> {
        match self.steps(engine).await {
            Ok(steps) => Ok(Saved { setup: self, steps }),
            Err(failure) => {
                if let Some(on_committed) = self.on_committed.take() {
                    on_committed(Outcome::Failed(&failure));
                }
                Err(failure)
            }
        }
    }

    async fn steps(&mut self, engine: &Engine) -> Result<Steps, Failure> {
        let applied = &self.built.applied;
        let mesh = engine
            .plan_mesh_for_setup(applied)
            .await
            .map_err(|concord_mesh::Stale| Failure::core("mesh candidate is stale"))?;
        let next_watchdog = engine
            .is_running()
            .then(|| engine.watchdog_config_for_options(&self.options, applied));
        let watchdog = engine.watchdog.prepare(next_watchdog);
        let accepted = match self.held.take() {
            Some(held) => held,
            None => engine.accepted.clone().lock_owned().await,
        };
        let save = std::mem::replace(&mut self.save, Save::Nothing);
        let durable = write_save(&self.home, save).await?;
        Ok(Steps {
            mesh,
            watchdog,
            accepted,
            durable,
        })
    }
}

impl Saved {
    async fn install(self, engine: &Engine) -> Live {
        let Saved { setup, mut steps } = self;
        let (mut state, built) = (setup.state, setup.built);
        let selected = if built.restore_selections {
            engine.selected_file.open(&setup.home).await
        } else {
            None
        };
        let mut seq = engine.intent.lock().await;
        Engine::apply_mesh(steps.mesh);
        // Goes first, so it neither samples nor sheds a runtime it was not configured for.
        engine.watchdog.retire(&steps.watchdog);
        let trusted_ca = setup.options.mitm_trusted_ca.clone();
        let mitm = engine.mitm.commit_apply_locked(setup.mitm, trusted_ca);
        engine.install_merged_options(setup.options);
        let retiring = state.applied.as_ref().map(|old| old.stop.clone());
        built.globals.put_in_force(&engine.shared);
        if let Some(old) = &state.applied {
            old.carried.retire_untaken(&built.applied.carried);
        }
        engine.warnings.store(Arc::new(built.warnings));
        engine.selected_file.install(selected, &built.outbounds);
        let refuses_all = built.applied.fell_back;
        engine.install_runtime(&built.runtime);
        engine.set_applied(&mut state.applied, Some(built.applied));
        if refuses_all {
            engine.close_all_connections();
        }
        *steps.accepted = setup.target;
        engine.watchdog.start(steps.watchdog);
        if let Some(line) = &setup.host_credential {
            state.host_credential = concord_inbound::parse_credential(line);
        }
        let applied = state.applied.as_ref().expect("applied installed in commit");
        // Before the announcement, after which a credential or port it drops admits no one.
        engine.shared.tunnel.set_status(TunnelStatus::Running);
        engine
            .hand_over_listeners(applied, &state.host_credential)
            .await;
        if let Some(on_committed) = setup.on_committed {
            on_committed(Outcome::Installed {
                general: &applied.general,
                external_ui: applied.external_ui.as_ref(),
            });
            engine.publish_standing();
        }
        engine.publish_change(&mut seq, setup.origin, Change::Applied);
        drop(seq);
        drop(steps.accepted);
        Live {
            state,
            home: setup.home,
            selections: setup.selections,
            runtime: built.runtime,
            outbounds: built.outbounds,
            rule_providers: built.rule_providers,
            deferred_geo: built.deferred_geo,
            durable: steps.durable,
            retiring,
            mitm,
        }
    }
}

impl Live {
    async fn settle(mut self, engine: &Engine) {
        // Only a header known to outlast a power loss lets what it replaced go.
        if let Some((Durable::Yes, header)) = self.durable {
            sweep_replaced(&self.home, header).await;
        }
        let state = &mut *self.state;
        let applied = state.applied.as_ref().expect("applied installed in commit");
        let shared = &engine.shared;
        // Before the TUN is reconciled: its route address sets are resolved against these.
        shared
            .rule_providers
            .store(Some(Arc::clone(&self.rule_providers)));
        // Before the old saver is told to stop: a query the old resolver took after the last
        // snapshot would hand out an address no file holds.
        engine
            .sync_dns_server(&mut state.dns_server, applied, &self.runtime)
            .await;
        if engine.is_running() && shared.host.tun == crate::TunOwner::Core {
            engine.reconcile_tun(&mut state.tun, applied).await;
        }
        engine.mitm.finish_post_commit(self.mitm).await;
        if let Some(old) = self.retiring {
            old.cancel();
        }
        shared.fake_ip_store.retire().await;
        if applied.store_fake_ip {
            crate::fake_ip_store::start(
                shared.fake_ip_store.clone(),
                &engine.own,
                self.home,
                self.runtime.dns.clone(),
                applied.stop.clone(),
            );
        }
        engine.start_ntp(applied, &self.outbounds);
        let answered = lock(&engine.answered).clone();
        self.outbounds
            .start_background(applied.stop.clone(), answered.clone());
        engine
            .own
            .spawn_to_end(super::proxies::report_selection_changes(
                self.selections,
                self.outbounds,
                shared.tunnel.clone(),
                engine.intent.clone(),
                engine.ordered_events.clone(),
                applied.stop.clone(),
            ));
        shared.geo.fetch_deferred(
            &self.deferred_geo,
            shared.fetcher.clone(),
            &applied.stop,
            &answered,
        );
        self.rule_providers
            .start(applied.stop.clone(), answered, &engine.tasks);
        engine.route.rule_sets_changed();
        engine.route.reset();
        shared.geo.sync_auto(
            applied.general.geo_auto_update,
            applied.general.geo_update_interval,
            shared.fetcher.clone(),
        );
    }
}

/// A saved header comes back with whether it outlasts a power loss.
async fn write_save(home: &Arc<HomeDir>, save: Save) -> Result<Option<(Durable, Header)>, Failure> {
    match save {
        Save::Nothing => Ok(None),
        Save::Working(bytes) => {
            crate::apply::save_profile(home, bytes).await?;
            Ok(None)
        }
        Save::Header(header) => {
            let home = home.clone();
            let saved = crate::ops::on_parse_stack(move || {
                crate::accepted::save_header(&home, &header).map(|durable| (durable, *header))
            })
            .await??;
            Ok(Some(saved))
        }
    }
}

/// The caller holds the config guard: a body the next apply has just written has no header yet.
async fn sweep_replaced(home: &Arc<HomeDir>, header: Header) {
    let home = home.clone();
    let swept = crate::ops::on_parse_stack(move || {
        crate::accepted::sweep(&home, header.body.as_ref());
    });
    if let Err(err) = swept.await {
        tracing::warn!("the config is applied, but the bodies it replaced were not removed: {err}");
    }
}

impl Engine {
    pub(super) async fn commit_setup(&self, prepared: Prepared) -> Result<(), Failure> {
        let committed = match prepared.save(self).await {
            Ok(saved) => {
                saved.install(self).await.settle(self).await;
                Ok(())
            }
            Err(failure) => Err(failure),
        };
        self.own
            .spawn_blocking(concord_platform::release_free_memory);
        committed
    }

    pub(super) fn install_runtime(&self, runtime: &Arc<Runtime>) {
        let settings = lock(&self.runtime_settings);
        if let Some(servers) = settings.system_dns.clone() {
            runtime.dns.set_system_servers(servers);
        }
        runtime.program.set_stats_enabled(settings.rule_stats);
        self.shared.tunnel.install(runtime.clone());
    }
}
