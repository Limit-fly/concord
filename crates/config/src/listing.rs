//! The groups and nodes a profile has, as the core shows them and as an app can while no core runs it.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use concord_common::mesh::TAILSCALE;
use concord_common::{OutboundKind, TestUrl};

use crate::builtin::REJECT_REPLIES;
use crate::error::Result;
use crate::group::{GroupDef, GroupKind};
use crate::members::{Candidate, Emptiness, Selection};
use crate::provider::{ProxyProviderDef, ProxySource, parse_provider_content_bounded};
use crate::proxy::{Capabilities, ProxyDef, ProxyKind, ProxyParse, parse_proxy};
use crate::{Map, Profile};

const GLOBAL: &str = "GLOBAL";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeView {
    pub name: Arc<str>,
    pub kind: &'static str,
    pub provider: Option<Arc<str>>,
}

/// `now` is `None` where no single member is known to be used, and `all` where a load balancer
/// has no members; `expected_status` and `fixed` exist only on the kinds the host reads them from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupView {
    pub name: Arc<str>,
    pub kind: &'static str,
    pub now: Option<String>,
    pub all: Option<Vec<Arc<str>>>,
    pub test_url: String,
    pub expected_status: Option<String>,
    pub fixed: Option<String>,
    pub hidden: bool,
    pub icon: String,
    pub empty_fallback: Arc<str>,
}

impl GroupView {
    /// Leaves out what a group of its kind has none of.
    pub fn of_its_kind(mut self, default_url: &TestUrl) -> GroupView {
        let is = |kind: GroupKind| self.kind == kind.display_name();
        let (selects, balances) = (is(GroupKind::Select), is(GroupKind::LoadBalance));
        let tests = [GroupKind::UrlTest, GroupKind::Smart, GroupKind::Fallback].map(is);
        if balances {
            self.now = None;
            self.all = self.all.filter(|all| !all.is_empty());
        }
        if selects {
            self.expected_status = None;
            if self.test_url == **default_url {
                self.test_url.clear();
            }
        }
        if !tests.contains(&true) {
            self.fixed = None;
        }
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyView {
    Node(NodeView),
    Group(GroupView),
}

#[derive(Clone, Debug, Default)]
pub struct ProxyViews {
    pub all: Vec<Arc<str>>,
    pub proxies: Vec<(Arc<str>, ProxyView)>,
}

impl ProxyViews {
    /// Group names in config order, the built-in `GLOBAL` first.
    pub fn order<'a>(
        groups: impl Iterator<Item = &'a Arc<str>>,
        builtin_global: bool,
    ) -> Vec<Arc<str>> {
        let first = builtin_global.then(|| Arc::from(GLOBAL));
        let named = groups.filter(|name| !(builtin_global && name.as_ref() == GLOBAL));
        first.into_iter().chain(named.cloned()).collect()
    }
}

/// The names that lead to a provider's node, which wins a name it shares with a node or a
/// group of the profile.
#[derive(Default)]
pub struct Provided(HashMap<Arc<str>, bool>);

impl Provided {
    /// Whether the name leads to this node. The first provider that has the name takes it, even
    /// if the core dropped its node.
    pub fn takes(&mut self, name: &Arc<str>, dropped: bool) -> bool {
        match self.0.entry(name.clone()) {
            Entry::Occupied(_) => false,
            Entry::Vacant(slot) => !*slot.insert(dropped),
        }
    }

    pub fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub fn has_dropped(&self, name: &str) -> bool {
        self.0.get(name) == Some(&true)
    }
}

#[derive(Clone)]
struct Listed {
    name: Arc<str>,
    kind: Kind,
}

#[derive(Clone)]
enum Kind {
    Live(&'static str),
    /// One the core drops, as the profile spells it.
    Dropped(Arc<str>),
}

impl Candidate for Listed {
    fn name(&self) -> &str {
        &self.name
    }

    fn type_name(&self) -> &str {
        match &self.kind {
            Kind::Live(kind) => kind,
            Kind::Dropped(kind) => kind,
        }
    }
}

impl Listed {
    fn live(name: &str, kind: &'static str) -> Listed {
        Listed {
            name: name.into(),
            kind: Kind::Live(kind),
        }
    }

    fn node(def: &ProxyDef) -> Listed {
        Listed::live(&def.name, def.kind.outbound_kind().wire_name())
    }

    fn is_live(&self) -> bool {
        matches!(self.kind, Kind::Live(_))
    }
}

pub struct ListingOptions<'a> {
    pub capabilities: &'a Capabilities,
    pub default_url: &'a TestUrl,
    /// By group. One whose group has no such member counts for nothing.
    pub picks: &'a BTreeMap<String, String>,
}

/// What a proxy provider has as listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderContent {
    pub count: usize,
    /// False where there is no file or it does not read, which leaves its `payload`.
    pub loaded: bool,
}

pub struct Listing {
    pub views: ProxyViews,
    /// In the order of the profile's.
    pub providers: Vec<ProviderContent>,
}

struct Provider {
    name: Arc<str>,
    items: Vec<Listed>,
}

impl Listing {
    /// A group that picks by itself has no `now`, as nothing was tested. `content` gives what a
    /// provider's file holds.
    pub fn of(
        profile: &Profile,
        options: &ListingOptions<'_>,
        content: impl Fn(&ProxyProviderDef) -> Option<Vec<u8>>,
    ) -> Result<Listing> {
        let own = own_nodes(profile);
        let mut contents = Vec::with_capacity(profile.proxy_providers.len());
        let mut providers = Vec::with_capacity(profile.proxy_providers.len());
        for def in &profile.proxy_providers {
            let (items, loaded) = nodes_of(def, options.capabilities, &content);
            let live = items.iter().filter(|item| item.is_live());
            let count = live.map(|item| &item.name).collect::<HashSet<_>>().len();
            contents.push(ProviderContent { count, loaded });
            providers.push(Provider {
                name: def.name.as_str().into(),
                items,
            });
        }
        let table = Table::of(profile, &own, &providers);
        let builtin_global = profile.groups.iter().any(|def| def.builtin_global);
        let groups = profile
            .groups
            .iter()
            .map(|def| table.group(profile, def, options));
        let groups = groups.collect::<Result<Vec<_>>>()?;

        let mut provided = Provided::default();
        let mut from_providers = Vec::new();
        for Provider { name, items } in &providers {
            let (live, dropped): (Vec<_>, Vec<_>) = items.iter().partition(|item| item.is_live());
            for item in live.into_iter().chain(dropped) {
                if provided.takes(&item.name, !item.is_live()) {
                    from_providers.extend(node_view(item, Some(name)));
                }
            }
        }
        let all = ProxyViews::order(groups.iter().map(|group| &group.name), builtin_global);
        let own = own.iter().filter(|item| !provided.has(&item.name));
        let own = own.filter_map(|item| node_view(item, None));
        let mut proxies: Vec<_> = own.chain(from_providers).collect();
        let groups = groups
            .into_iter()
            .filter(|group| !provided.has(&group.name));
        proxies.extend(groups.map(|group| (group.name.clone(), ProxyView::Group(group))));
        Ok(Listing {
            views: ProxyViews { all, proxies },
            providers: contents,
        })
    }
}

impl ProxyKind {
    /// Of the node the core builds from it.
    pub fn outbound_kind(&self) -> OutboundKind {
        match self {
            ProxyKind::Direct(_) => OutboundKind::Direct,
            ProxyKind::Reject(_) => OutboundKind::Reject,
            ProxyKind::Dns(_) => OutboundKind::Dns,
            ProxyKind::Rematch(_) => OutboundKind::Rematch,
            ProxyKind::Ss(_) => OutboundKind::Shadowsocks,
            ProxyKind::Vmess(_) => OutboundKind::Vmess,
            ProxyKind::Vless(_) => OutboundKind::Vless,
            ProxyKind::Trojan(_) => OutboundKind::Trojan,
            ProxyKind::Hysteria2(_) => OutboundKind::Hysteria2,
            ProxyKind::Tuic(_) => OutboundKind::Tuic,
            ProxyKind::AnyTls(_) => OutboundKind::AnyTls,
            ProxyKind::Socks5(_) => OutboundKind::Socks5,
            ProxyKind::GostRelay(_) => OutboundKind::GostRelay,
            ProxyKind::Http(_) => OutboundKind::Http,
            ProxyKind::WireGuard(_) => OutboundKind::WireGuard,
            ProxyKind::Masque(_) => OutboundKind::Masque,
            ProxyKind::OpenVpn(_) => OutboundKind::OpenVpn,
            ProxyKind::Hysteria(_) => OutboundKind::Hysteria,
            ProxyKind::Ssr(_) => OutboundKind::ShadowsocksR,
            ProxyKind::Snell(_) => OutboundKind::Snell,
            ProxyKind::Mieru(_) => OutboundKind::Mieru,
            ProxyKind::Ssh(_) => OutboundKind::Ssh,
            ProxyKind::ShadowQuic(_) => OutboundKind::ShadowQuic,
            ProxyKind::Naive(_) => OutboundKind::Naive,
            ProxyKind::TrustTunnel(_) => OutboundKind::TrustTunnel,
            ProxyKind::EasyTier(_) => OutboundKind::EasyTier,
        }
    }
}

fn node_view(item: &Listed, provider: Option<&Arc<str>>) -> Option<(Arc<str>, ProxyView)> {
    let Kind::Live(kind) = item.kind else {
        return None;
    };
    let view = NodeView {
        name: item.name.clone(),
        kind,
        provider: provider.cloned(),
    };
    Some((item.name.clone(), ProxyView::Node(view)))
}

/// Those a list shows; a group can also name one of `REJECT_REPLIES`.
fn own_nodes(profile: &Profile) -> Vec<Listed> {
    let builtins = [
        ("DIRECT", OutboundKind::Direct),
        ("REJECT", OutboundKind::Reject),
        ("REJECT-DROP", OutboundKind::RejectDrop),
        ("COMPATIBLE", OutboundKind::Compatible),
        ("PASS", OutboundKind::Pass),
        ("PASS-RULE", OutboundKind::PassRule),
    ];
    let mesh = profile.mesh.tailscale.as_ref();
    let mesh = mesh.map(|_| (TAILSCALE, OutboundKind::Tailscale));
    let builtins = builtins.into_iter().chain(mesh);
    let builtins = builtins.map(|(name, kind)| Listed::live(name, kind.wire_name()));
    builtins
        .chain(profile.proxies.iter().map(Listed::node))
        .collect()
}

fn nodes_of(
    def: &ProxyProviderDef,
    capabilities: &Capabilities,
    content: impl Fn(&ProxyProviderDef) -> Option<Vec<u8>>,
) -> (Vec<Listed>, bool) {
    let listed = |maps: Vec<Map>| {
        let selected = def.select_proxies(maps)?;
        let nodes = selected.iter().map(|map| {
            Ok(match parse_proxy(map, capabilities)? {
                ProxyParse::Ok(def) => Listed::node(&def),
                ProxyParse::Quarantined { name, kind, .. } => Listed {
                    name: name.into(),
                    kind: Kind::Dropped(kind.into()),
                },
            })
        });
        nodes.collect::<Result<Vec<_>>>()
    };
    let is_inline = matches!(def.source, ProxySource::Inline { .. });
    let bytes = (!is_inline).then(|| content(def)).flatten();
    let bytes = bytes.filter(|bytes| bytes.len() as u64 <= def.limit());
    let loaded = bytes.and_then(|bytes| {
        let key = Some(def.age_secret_key.as_str());
        let maps = parse_provider_content_bounded(&bytes, key, def.limit());
        maps.and_then(listed).ok()
    });
    match loaded {
        Some(nodes) => (nodes, true),
        None => (
            listed(def.initial_payload().to_vec()).unwrap_or_default(),
            false,
        ),
    }
}

struct Table<'a> {
    nodes: HashMap<&'a str, Listed>,
    providers: HashMap<&'a str, &'a [Listed]>,
}

impl<'a> Table<'a> {
    fn of(profile: &'a Profile, own: &'a [Listed], providers: &'a [Provider]) -> Table<'a> {
        let replies = REJECT_REPLIES
            .iter()
            .map(|name| (*name, Listed::live(name, OutboundKind::Reject.wire_name())));
        let own = own.iter().map(|item| (item.name.as_ref(), item.clone()));
        let providers = providers
            .iter()
            .map(|provider| (provider.name.as_ref(), &provider.items[..]));
        let mut nodes: HashMap<_, _> = replies.chain(own).collect();
        for def in &profile.groups {
            let group = Listed::live(&def.name, def.kind.display_name());
            nodes.entry(def.name.as_str()).or_insert(group);
        }
        Table {
            nodes,
            providers: providers.collect(),
        }
    }

    fn group(
        &self,
        profile: &Profile,
        def: &GroupDef,
        options: &ListingOptions<'_>,
    ) -> Result<GroupView> {
        let own = def
            .proxies
            .iter()
            .filter_map(|name| self.nodes.get(name.as_str()).cloned());
        let own: Vec<_> = own.collect();
        let uses = def.use_providers.iter();
        let uses = uses.filter_map(|name| Some((name.as_str(), *self.providers.get(&**name)?)));
        let uses: Vec<_> = uses.collect();
        let items = Selection::of(def)?.members(&own, &uses);
        let (live, dropped): (Vec<_>, Vec<_>) = items.into_iter().partition(|item| item.is_live());

        let is_leaf = |name: &str| {
            self.nodes.contains_key(name) && !profile.groups.iter().any(|group| group.name == name)
        };
        let (empty_fallback, explicit) = def.fallback(is_leaf);
        let empty_fallback: Arc<str> = empty_fallback.into();
        let any_dropped = !dropped.is_empty() || profile.refused_groups.contains(&def.name);
        let emptiness = Emptiness::of(live.is_empty(), any_dropped, explicit);
        let all: Vec<Arc<str>> = match emptiness {
            Emptiness::NotEmpty => live.into_iter().map(|item| item.name).collect(),
            Emptiness::Fallback => vec![empty_fallback.clone()],
            Emptiness::Quarantined => Vec::new(),
        };

        let pick = options.picks.get(&def.name);
        let pick = pick.filter(|pick| all.iter().any(|name| **name == ***pick));
        let used = def.use_providers.iter();
        let used = used.filter_map(|name| profile.proxy_providers.iter().find(|p| p.name == *name));
        let checked_at = used.filter_map(|provider| provider.health_check.url.as_ref());
        let url = def.test_url(checked_at, options.default_url);
        let now = (def.kind == GroupKind::Select).then(|| {
            let default = Some(&def.default_selected).filter(|name| !name.is_empty());
            let chosen = pick.or(default).map(String::as_str).filter(|chosen| {
                all.iter().any(|name| &**name == *chosen)
                    || dropped.iter().any(|item| &*item.name == *chosen)
            });
            let first = || all.first().or(dropped.first().map(|item| &item.name));
            match emptiness {
                Emptiness::NotEmpty => chosen.or_else(|| first().map(|name| &**name)),
                _ => first().map(|name| &**name),
            }
            .unwrap_or_default()
            .to_owned()
        });
        let view = GroupView {
            name: def.name.as_str().into(),
            kind: def.kind.display_name(),
            now,
            all: Some(all),
            test_url: url.to_string(),
            expected_status: Some(def.expected_status.clone()),
            fixed: Some(pick.cloned().unwrap_or_default()),
            hidden: def.hidden || def.builtin_global,
            icon: def.icon.clone(),
            empty_fallback,
        };
        Ok(view.of_its_kind(options.default_url))
    }
}
