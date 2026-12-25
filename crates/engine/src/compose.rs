use std::io;
use std::path::Path;
use std::sync::Arc;

use serde_json::Value;

use concord_compose::{Cache, Console, Host, Level};
use concord_config::ConfigError;
use concord_config::compose::{ProfileDocument, profile_document};
use concord_config::yaml::ParsedDocument;
use concord_platform::{CallerScope, HomeDir};

pub use concord_compose::{ComposeError, Stage};
pub(crate) use concord_compose::{Made, compose};
pub use concord_config::compose::{
    Edit, PatchEntry, Pointer, Projection, Recipe, RecipeUpdate, Report as ComposeReport,
};

use crate::error::Failure;
use crate::ops::{PROFILE_FILE_LIMIT, on_parse_stack};

pub fn update_in_file(home: &HomeDir, path: &Path) -> Result<RecipeUpdate, ConfigError> {
    let fail = |err: &dyn std::fmt::Display| ConfigError::new(format!("{}: {err}", path.display()));
    let bytes = home
        .read_caller(path, PROFILE_FILE_LIMIT)
        .map_err(|err| fail(&err))?;
    let ProfileDocument::Recipe(value) = profile_document(&bytes).map_err(|err| fail(&err))? else {
        return Err(fail(&"the file holds no compose"));
    };
    let update: RecipeUpdate = serde_json::from_value(value).map_err(|err| fail(&err))?;
    Ok(update.relative_to(path.parent().unwrap_or(Path::new(""))))
}

pub type Section = Result<Value, ConfigError>;

const BUILD: &str = match option_env!("CONCORD_BUILD_ID") {
    Some(build) => build,
    None => crate::VERSION,
};

/// The recipe a config was made from, and whether a request at run time set it, which a reload
/// of the file the core started from then keeps.
#[derive(Clone, Debug, PartialEq)]
pub struct InForce {
    pub recipe: Recipe,
    pub runtime: bool,
}

pub struct Preview {
    pub projection: Projection,
    pub report: ComposeReport,
    pub document: Option<String>,
    pub digest: Option<String>,
}

pub(crate) enum Document {
    Profile(ParsedDocument),
    Composed(Result<Made, ComposeError>, InForce),
}

impl Document {
    pub(crate) fn recipe(&self) -> Option<&InForce> {
        match self {
            Document::Profile(_) => None,
            Document::Composed(_, in_force) => Some(in_force),
        }
    }
}

/// Where a make reads its files; with `keep`, where a script's output is kept.
pub(crate) struct Reads<'a> {
    pub(crate) scope: &'a CallerScope,
    pub(crate) keep: Option<Kept<'a>>,
    /// The most a script's heap may take.
    pub(crate) heap: Option<usize>,
}

pub(crate) struct Kept<'a>(&'a HomeDir);

impl Cache for Kept<'_> {
    fn read(&self, slot: &str) -> Option<Vec<u8>> {
        self.0
            .read_bounded(self.0.join(slot), PROFILE_FILE_LIMIT)
            .ok()
    }

    fn write(&self, slot: &str, text: &str) {
        let path = self.0.join(slot);
        let written = path
            .parent()
            .map_or(Ok(()), |dir| self.0.create_dir_all(dir))
            .and_then(|()| self.0.write_private(&path, text.as_bytes()));
        if let Err(err) = written {
            tracing::warn!("the script's output was not kept for the next apply: {err}");
        }
    }

    fn build(&self) -> &str {
        BUILD
    }
}

impl Host for Reads<'_> {
    fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        HomeDir::read_scoped(self.scope, path, PROFILE_FILE_LIMIT)
    }

    fn cache(&self) -> Option<&dyn Cache> {
        self.keep.as_ref().map(|kept| kept as &dyn Cache)
    }

    fn script_heap(&self) -> Option<usize> {
        self.heap
    }

    fn console(&self, script: &str) -> Console {
        let name = script.to_string();
        Box::new(move |level, line| match level {
            Level::Debug => tracing::debug!("[profile script] {name}: {line}"),
            Level::Info => tracing::info!("[profile script] {name}: {line}"),
            Level::Warn => tracing::warn!("[profile script] {name}: {line}"),
            Level::Error => tracing::error!("[profile script] {name}: {line}"),
        })
    }
}

/// What `make` does with the files a recipe names read as the engine reads a caller's file in
/// `home`, relative paths from there, and a script's output kept there.
pub(crate) fn in_home<T>(
    home: &Arc<HomeDir>,
    host: &crate::HostProfile,
    make: impl FnOnce(&Reads<'_>) -> T,
) -> T {
    let scope = CallerScope::embedded(Some(Arc::clone(home)), false);
    make(&Reads {
        scope: &scope,
        keep: Some(Kept(home)),
        heap: host.resources.profile_script_heap,
    })
}

/// Reads `bytes`, the text of `file` or of a request, as a profile or a recipe, whose relative
/// paths are read from `dir`. `update` sets the recipe in part over the file's, or over one whose
/// source is the file, made then from `bytes` as they were read.
pub(crate) fn document_of(
    reads: &Reads<'_>,
    (bytes, file, dir): (&[u8], Option<&Path>, &Path),
    update: Option<&RecipeUpdate>,
) -> Result<Document, ConfigError> {
    let (recipe, read) = match (profile_document(bytes)?, file, update) {
        (ProfileDocument::Recipe(value), _, _) => {
            (Recipe::from_value(value)?.relative_to(dir), None)
        }
        (ProfileDocument::Profile(document), Some(file), Some(_)) => {
            (Recipe::of_source(file.to_string_lossy()), Some(*document))
        }
        (ProfileDocument::Profile(document), _, _) => return Ok(Document::Profile(*document)),
    };
    let recipe = match update {
        Some(update) => recipe.updated(update.clone()),
        None => recipe,
    };
    let read = read.filter(|_| {
        file.is_some_and(|file| HomeDir::same_scoped(reads.scope, &recipe.source.path, file))
    });
    let made = compose(reads, &recipe, read.map(|document| (bytes, document)));
    Ok(Document::Composed(
        made,
        InForce {
            recipe,
            runtime: false,
        },
    ))
}

impl crate::Engine {
    pub async fn preview(
        &self,
        recipe: Recipe,
        sections: Vec<String>,
        whole: bool,
    ) -> Result<Preview, Failure> {
        let home = self
            .home()
            .ok_or_else(|| Failure::core("the engine is not initialized"))?;
        let recipe = recipe.relative_to(home.root());
        let host = self.shared.host.clone();
        on_parse_stack(move || {
            let made = in_home(&home, &host, |reads| compose(reads, &recipe, None))
                .map_err(Failure::Compose)?;
            let projection = concord_config::compose::project(&made.document, &sections);
            let document = whole.then(|| preview_yaml(&made.document));
            let digest = match concord_config::RawConfig::from_document(made.document) {
                Ok(raw) => Some(crate::apply::profile_digest(&crate::apply::host_text(&raw))),
                Err(err) if whole => {
                    return Err(Failure::Compose(ComposeError::at(Stage::Load)(err)));
                }
                Err(_) => None,
            };
            Ok(Preview {
                projection,
                report: made.report,
                document,
                digest,
            })
        })
        .await?
    }

    pub fn set_started_from(&self, from: crate::StartedFrom) {
        *concord_common::sync::lock(&self.started_from) = from;
    }
}

fn preview_yaml(document: &ParsedDocument) -> String {
    let mut out = String::new();
    for (key, value) in &document.root {
        concord_config::yaml::write_entry(&mut out, key, value);
    }
    if let Some(rules) = &document.rules {
        concord_config::yaml::write_rules(&mut out, "rules", rules);
    }
    if out.is_empty() {
        out.push_str("{}\n");
    }
    out
}

#[cfg(test)]
#[path = "compose_tests.rs"]
mod tests;
