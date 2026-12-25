use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwapOption;
use concord_common::sync::lock;
use concord_config::general::General;
use concord_download::Fetcher;
use concord_platform::HomeDir;
use concord_rules::geo::GeoFile;
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

use crate::resources::{GeoUpdater, GeoUrls, Identity, RuleProviders, TunnelFetcher};

/// What the core downloads for the config in force: the geo files and rule sets, and as whom.
pub(crate) struct Resources {
    geo: Arc<GeoUpdater>,
    fetcher: Arc<TunnelFetcher>,
    /// The next config starts its rule sets from them.
    rule_providers: Arc<ArcSwapOption<RuleProviders>>,
    /// Cancelled once the apply in progress has answered, or when none holds it; until then
    /// each provider's first load keeps its outcome to itself.
    answered: Mutex<CancellationToken>,
}

impl Resources {
    pub(super) fn new(geo: Arc<GeoUpdater>, fetcher: Arc<TunnelFetcher>) -> Self {
        let answered = CancellationToken::new();
        answered.cancel();
        Self {
            geo,
            fetcher,
            rule_providers: Arc::default(),
            answered: Mutex::new(answered),
        }
    }

    pub(super) fn open(&self, home: &Arc<HomeDir>) {
        self.geo.set_home(home.clone());
        self.geo.reopen();
        self.geo.store.set_dir(home.root());
    }

    pub(super) fn close(&self) {
        self.geo.close();
        self.rule_providers.store(None);
    }

    pub(crate) fn geo(&self) -> &Arc<GeoUpdater> {
        &self.geo
    }

    pub(crate) fn fetcher(&self) -> &Arc<TunnelFetcher> {
        &self.fetcher
    }

    pub(crate) fn rule_providers(&self) -> Option<Arc<RuleProviders>> {
        self.rule_providers.load_full()
    }

    pub(super) fn watch_rule_providers(
        &self,
    ) -> impl Fn() -> Option<Arc<RuleProviders>> + Send + 'static {
        let current = self.rule_providers.clone();
        move || current.load_full()
    }

    pub(super) fn take_rule_providers(&self, providers: Arc<RuleProviders>) {
        self.rule_providers.store(Some(providers));
    }

    pub(crate) fn put_in_force(&self, urls: Arc<GeoUrls>, identity: Arc<Identity>) {
        self.geo.urls.store(urls);
        self.fetcher.identity.store(identity);
    }

    pub(super) fn patch(&self, general: &General, links: &BTreeMap<String, String>) {
        let urls = (**self.geo.urls.load()).clone();
        self.geo.urls.store(Arc::new(urls.with(links)));
        self.sync_auto(general);
    }

    pub(super) fn sync_auto(&self, general: &General) {
        let (enabled, hours) = (general.geo_auto_update, general.geo_update_interval);
        self.geo.sync_auto(enabled, hours, self.fetcher.clone());
    }

    pub(super) fn hold_first_loads(&self) -> DropGuard {
        let token = CancellationToken::new();
        let earlier = std::mem::replace(&mut *lock(&self.answered), token.clone());
        earlier.cancel();
        token.drop_guard()
    }

    pub(super) fn answered(&self) -> CancellationToken {
        lock(&self.answered).clone()
    }

    pub(super) fn start_first_loads(
        &self,
        rule_providers: &Arc<RuleProviders>,
        deferred: &[GeoFile],
        stop: &CancellationToken,
        answered: CancellationToken,
        tasks: &TaskTracker,
    ) {
        let fetcher: Arc<dyn Fetcher> = self.fetcher.clone();
        self.geo.fetch_deferred(deferred, fetcher, stop, &answered);
        rule_providers.start(stop.clone(), answered, tasks);
    }
}
