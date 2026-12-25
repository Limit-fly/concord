use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use concord_download::http::Target;
use concord_download::{FetchRequest, download_spilled};
use concord_platform::HomeDir;
use concord_rules::geo::GeoFile;

use super::providers::request_failure;
use super::{Engine, NOT_INITIALIZED};
use crate::error::{Failure, ResourceError};
use crate::ops::{self, RuleSetSource};
use crate::resources;
use crate::views::RuleSetInfo;

const DOWNLOAD_LIMIT: u64 = 128 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(20);

fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// A file a host asks for, whatever it holds.
pub struct DownloadRequest {
    pub url: String,
    /// `temp/` and a plain name.
    pub file: String,
    pub direct: bool,
    pub check_certificate: bool,
    pub user_agent: Option<String>,
    pub limit: Option<u64>,
    pub timeout: Option<Duration>,
}

impl DownloadRequest {
    pub(super) fn fetch(self) -> FetchRequest {
        let user_agent = self.user_agent.map(|agent| ("User-Agent".into(), agent));
        FetchRequest {
            url: self.url,
            headers: user_agent.into_iter().collect(),
            via_proxy: self.direct.then(|| "DIRECT".to_string()),
            limit: self.limit.unwrap_or(DOWNLOAD_LIMIT).min(DOWNLOAD_LIMIT),
            timeout: self.timeout.unwrap_or(DOWNLOAD_TIMEOUT),
        }
    }
}

pub struct Downloaded {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Bytes written, for a success.
    pub size: Option<u64>,
}

impl Engine {
    pub async fn download(&self, request: DownloadRequest) -> Result<Downloaded, Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        let invalid = |err: &dyn std::fmt::Display| Failure::InvalidArguments(err.to_string());
        let url = url::Url::parse(&request.url).map_err(|err| invalid(&err))?;
        Target::from_url(&url).map_err(|err| invalid(&err))?;
        let name = request.file.strip_prefix("temp/");
        if !name.is_some_and(is_plain_name) {
            return Err(invalid(&"the file is not a plain name in temp/"));
        }
        let file = home.confine(&request.file).map_err(|err| invalid(&err))?;
        if request.direct {
            self.ensure_own_route().await?;
        } else if self.runtime().is_none_or(|runtime| runtime.refuses_all()) {
            return Err(Failure::NoRules);
        }
        let identity = self.shared.fetcher.identity.load_full();
        let fetcher = &self.shared.fetcher;
        let fetcher = fetcher.fetch_as_with_skip(&identity, !request.check_certificate);
        let (head, body) = download_spilled(&fetcher, request.fetch(), &home, &home.join("temp"))
            .await
            .map_err(|err| request_failure(ResourceError::Fetch(err), None))?;
        let size = head.is_success().then(|| body.len());
        if size.is_some() {
            body.store_private(&home, file)?;
        }
        Ok(Downloaded {
            status: head.status,
            headers: head.headers,
            size,
        })
    }

    pub async fn compile_rule_set(
        &self,
        name: &str,
        url: &str,
        refuse_empty: bool,
    ) -> Result<RuleSetInfo, Failure> {
        let (home, source, from) = self.rule_set_source(name, url, refuse_empty).await?;
        let (spilled, compiled) = ops::read_rule_set(from, concord_rules::compile_rule_set).await?;
        if let Some(spilled) = spilled {
            spilled.store(&home, &source)?;
        }
        if let Some(mrs) = &compiled.mrs {
            let mut target = source.clone().into_os_string();
            target.push(".mrs");
            home.write_atomic(std::path::PathBuf::from(target), mrs)?;
        }
        Ok(RuleSetInfo {
            behavior: compiled.info.behavior.name(),
            format: compiled.info.format.name(),
        })
    }

    /// As `compile_rule_set` without writing an `.mrs`: what a provider that declares neither
    /// behavior nor format would read the source as.
    pub async fn inspect_rule_set(
        &self,
        name: &str,
        url: &str,
        refuse_empty: bool,
    ) -> Result<RuleSetInfo, Failure> {
        let (home, source, from) = self.rule_set_source(name, url, refuse_empty).await?;
        let (spilled, info) = ops::read_rule_set(from, concord_rules::inspect_rule_set).await?;
        if let Some(spilled) = spilled {
            spilled.store(&home, &source)?;
        }
        Ok(RuleSetInfo {
            behavior: info.behavior.name(),
            format: info.format.name(),
        })
    }

    /// Where the rule set `name` is kept, and its new content: downloaded from `url`, or the
    /// file already there when `url` is empty.
    async fn rule_set_source(
        &self,
        name: &str,
        url: &str,
        refuse_empty: bool,
    ) -> Result<(Arc<HomeDir>, PathBuf, RuleSetSource), Failure> {
        let home = self.home().ok_or_else(|| Failure::core(NOT_INITIALIZED))?;
        if !is_plain_name(name) {
            return Err(Failure::InvalidArguments(
                "invalid rule set name".to_string(),
            ));
        }
        let source = home.join("providers").join("rules").join(name);
        let from = if url.is_empty() {
            RuleSetSource::Local {
                home: home.clone(),
                path: source.clone(),
                allow_empty: !refuse_empty,
            }
        } else {
            self.ensure_own_route().await?;
            RuleSetSource::Downloaded(
                resources::download_spilled_ok(
                    &*self.shared.fetcher,
                    resources::rule_set_request(url),
                    &home,
                    home.root(),
                )
                .await
                .map_err(|err| request_failure(err, None))?,
            )
        };
        Ok((home, source, from))
    }

    /// Starts an update of `kind`, or joins the one already running, and resolves with how it
    /// ended.
    pub fn geo_update_outcome(
        &self,
        kind: &str,
    ) -> Result<impl Future<Output = Result<(), Failure>> + Send + 'static, Failure> {
        let file = GeoFile::from_kind(kind).ok_or_else(|| Failure::UnknownGeo(kind.to_string()))?;
        let fetcher = self.shared.fetcher.clone();
        Ok(self.shared.geo.update_or_join(file, fetcher))
    }

    pub fn geo_update(self: &Arc<Self>, kind: &str) -> Result<(), Failure> {
        let file = GeoFile::from_kind(kind).ok_or_else(|| Failure::UnknownGeo(kind.to_string()))?;
        let claim = self
            .shared
            .geo
            .claim(file)
            .ok_or_else(|| Failure::GeoUpdating(kind.to_string()))?;
        self.shared
            .geo
            .spawn_update(claim, self.shared.fetcher.clone());
        Ok(())
    }
}
