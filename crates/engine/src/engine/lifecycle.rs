use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::Ordering;

use concord_platform::HomeDir;
use concord_tunnel::TunnelStatus;
use tokio::sync::watch;

use super::commit::{Claim, Teardown};
use super::{Engine, LifeTicket, SHUTDOWN_GRACE};
use crate::error::Failure;
use crate::faults::ServiceFault;

#[derive(Clone, Default)]
pub struct Standing {
    pub lifetime: Option<LifeTicket>,
    pub initialized: bool,
    pub configured: bool,
    pub running: bool,
    pub faults: Vec<ServiceFault>,
}

impl Engine {
    fn home_for(&self, home_dir: &str) -> HomeDir {
        #[cfg(windows)]
        if self.profile_controller.load(Ordering::Relaxed) {
            return HomeDir::unprivileged(home_dir);
        }
        HomeDir::new(home_dir)
    }
    /// Initializes (or switches) the engine's home directory, once the config commit in
    /// progress, if any, has finished. A caller that goes away before then leaves the home as it
    /// was.
    ///
    /// Requires the engine's Tokio runtime to stay alive until initialization finishes; runtime
    /// shutdown mid-switch is a process-exit path and surfaces as an `init switch task aborted`
    /// error without guaranteeing restoration of the previous active home.
    pub async fn init_async(
        self: &Arc<Self>,
        home_dir: &str,
        sdk_version: i32,
    ) -> Result<(), Failure> {
        self.init_with_home(self.home_for(home_dir), sdk_version)
            .await
    }

    /// `init_async` for a home whose access policy the caller chose.
    pub async fn init_with_home(
        self: &Arc<Self>,
        home: HomeDir,
        sdk_version: i32,
    ) -> Result<(), Failure> {
        self.life.reopen_once_ended().await?;
        let state = self.state.clone().lock_owned().await;
        self.life.reopen_queued()?;
        let engine = Arc::clone(self);
        self.own
            .spawn_independent(async move {
                let switched = engine.run_init_switch(home, sdk_version).await;
                engine.publish_standing();
                drop(state);
                switched
            })
            .await
            .map_err(|_| Failure::core("init switch task aborted"))?
    }

    pub(super) fn set_running(&self, running: bool) {
        self.life.set_running(running);
        self.mitm.set_running(running);
    }

    pub fn standing(&self) -> watch::Receiver<Standing> {
        self.standing.subscribe()
    }

    pub fn read_standing(&self) -> Standing {
        Standing {
            lifetime: self.life_ticket().ok(),
            initialized: self.is_initialized(),
            configured: self.is_configured(),
            running: self.is_running(),
            faults: self.faults(),
        }
    }

    /// Reads under the channel's lock, so a reading never lands after a later one.
    pub fn publish_standing(&self) {
        self.standing
            .send_modify(|standing| *standing = self.read_standing());
    }

    /// Ends the lifetime from the first poll: its tickets are refused and its pressure is
    /// cleared there. The teardown runs on a task of its own, so a caller that stops waiting,
    /// such as one bounded by a timeout at exit, leaves it to finish.
    pub async fn shutdown(self: &Arc<Self>) {
        match self.pressure.seal() {
            None => {}
            Some(Claim::Ours(teardown)) => {
                let engine = Arc::clone(self);
                let task = self
                    .own
                    .spawn_independent(async move { engine.teardown(teardown).await });
                if let Err(err) = task.await {
                    tracing::error!("[Engine] shutdown ended before its teardown finished: {err}");
                }
            }
            Some(Claim::Theirs) => {
                let owed = self.life.left_owed().await;
                if owed {
                    tracing::error!("[Engine] the teardown this shutdown joined is still owed");
                }
            }
        }
        self.publish_standing();
    }

    pub(super) async fn teardown(&self, teardown: Teardown) {
        let mut state = self.state.lock().await;
        // Rebound to drop before the lock does: an unfinished teardown is owed before an init
        // can take the config.
        let teardown = teardown;
        self.watchdog.stop();
        self.shared.mesh.halt();
        self.set_running(false);
        self.mitm.shutdown().await;
        self.route.watch(false);
        self.listeners.stop_all(&self.own).await;
        self.tun.lock().await.close().await;
        if let Some(stopped) = state.dns_server.take() {
            stopped.stop().await;
        }
        self.shared.mesh.drained().await;
        self.shared.geo.close();
        self.shared.rule_providers.store(None);
        if let Some(applied) = &state.applied {
            applied.stop.cancel();
        }
        self.set_applied(&mut state.applied, None);
        *self.accepted.lock().await = None;
        self.warnings.store(Arc::default());
        self.shared.proxy_tasks.stop();
        self.table.close_all();
        self.shared.tunnel.set_status(TunnelStatus::Suspended);
        {
            let _seq = self.intent.lock().await;
            self.shared.tunnel.clear();
        }
        self.selected_file.close().await;
        self.tasks.close();
        if tokio::time::timeout(SHUTDOWN_GRACE, self.tasks.wait())
            .await
            .is_err()
        {
            tracing::warn!(
                "[Engine] {} background tasks still running {SHUTDOWN_GRACE:?} into shutdown",
                self.tasks.len()
            );
        }
        self.tasks.reopen();
        teardown.finish();
        self.publish_standing();
    }
}
