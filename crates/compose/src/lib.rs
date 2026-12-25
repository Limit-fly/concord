//! Makes a profile from a recipe: its source, a script over it, and a patch. The core and a host
//! that writes the profile itself run the same steps; each brings its own files and log.

#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

#[cfg(feature = "script")]
mod script;

use std::io;

use md5::{Digest, Md5};
use serde_json::Value;
use sha2::Sha256;

use concord_config::compose::{
    Recipe, Report, apply_patch, read_document, restrict_source, withhold_host_effects,
};
use concord_config::yaml::ParsedDocument;
use concord_config::{ConfigError, Map};

#[cfg(feature = "script")]
use script::{ProfileScriptError, run_profile_script};

#[cfg(feature = "script")]
const CACHE_DIR: &str = "cache/compose";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

pub type Console = Box<dyn Fn(Level, &str)>;

pub trait Host {
    fn read(&self, path: &str) -> io::Result<Vec<u8>>;

    /// Where a script's output is kept for the next make; `None` keeps nothing.
    fn cache(&self) -> Option<&dyn Cache>;

    fn script_heap(&self) -> Option<usize>;

    fn console(&self, script: &str) -> Console;
}

/// Files under a home directory, each named by a `slot` relative to it.
pub trait Cache {
    fn read(&self, slot: &str) -> Option<Vec<u8>>;

    /// A failure costs only running the script again.
    fn write(&self, slot: &str, text: &str);

    /// Names the build: another one's script engine may answer differently.
    fn build(&self) -> &str;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Source,
    Script,
    Patch,
    Load,
}

impl Stage {
    pub fn code(self) -> &'static str {
        match self {
            Stage::Source => "compose_source",
            Stage::Script => "compose_script",
            Stage::Patch => "compose_patch",
            Stage::Load => "compose_load",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{}: {error}", match .stage { Stage::Source => "the source", Stage::Script => "the script", Stage::Patch => "the patch", Stage::Load => "the profile made" })]
pub struct ComposeError {
    pub stage: Stage,
    pub error: ConfigError,
    /// The script needs more memory than this host lets it take.
    pub over_memory: bool,
}

impl ComposeError {
    pub fn at(stage: Stage) -> impl FnOnce(ConfigError) -> ComposeError {
        move |error| ComposeError {
            stage,
            error,
            over_memory: false,
        }
    }

    fn at_script(error: ConfigError) -> ComposeError {
        ComposeError::at(Stage::Script)(error)
    }
}

pub struct Made {
    pub document: ParsedDocument,
    pub report: Report,
}

fn open(path: &str, err: io::Error) -> ConfigError {
    ConfigError::new(format!("open {path}: {err}"))
}

pub fn compose(
    host: &dyn Host,
    recipe: &Recipe,
    source: Option<(&[u8], ParsedDocument)>,
) -> Result<Made, ComposeError> {
    let path = &recipe.source.path;
    let at_source =
        |err: ConfigError| ComposeError::at(Stage::Source)(err.with_path("/source/path"));
    let read;
    let (bytes, document) = match source {
        Some((bytes, document)) => (bytes, Some(document)),
        None => {
            read = host.read(path).map_err(|err| at_source(open(path, err)))?;
            (&read[..], None)
        }
    };
    if bytes.is_empty() {
        return Err(at_source(ConfigError::new("the profile is empty")));
    }
    let mut document = match document {
        Some(document) => document,
        None => read_document(bytes).map_err(ComposeError::at(Stage::Source))?,
    };
    let mut report = Report::default();
    if let Some(script) = &recipe.script {
        let source = Sha256::digest(bytes);
        document = scripted(host, recipe, script, document, &source).map_err(|mut err| {
            err.error = err.error.with_path("/script");
            err
        })?;
    }
    let losses = restrict_source(&mut document.root, &recipe.source, &mut report);
    if let Some(dir) = &recipe.providers {
        confine_providers(&mut document.root, dir);
    }
    apply_patch(&mut document, &recipe.patch, losses, &mut report)
        .map_err(ComposeError::at(Stage::Patch))?;
    if !recipe.host_effects {
        withhold_host_effects(&mut document.root, &mut report);
    }
    Ok(Made { document, report })
}

#[cfg(feature = "script")]
fn scripted(
    host: &dyn Host,
    recipe: &Recipe,
    script: &str,
    document: ParsedDocument,
    source: &[u8],
) -> Result<ParsedDocument, ComposeError> {
    use concord_config::compose::{script_input, script_output};
    let failed = ComposeError::at_script;
    let code = host.read(script).map_err(|err| failed(open(script, err)))?;
    let cache = host.cache().map(|cache| {
        let key = cache_key(source, &code, cache.build());
        (cache, cache_slot(&recipe.source.path), key)
    });
    if let Some((cache, slot, key)) = &cache
        && let Some(kept) = cache.read(slot).and_then(|bytes| cached(bytes, key))
    {
        return Ok(kept.unwrap_or(document));
    }
    let input = script_input(&document).map_err(failed)?;
    let heap = host.script_heap();
    let output = run_profile_script(&code, &input, heap, host.console(script)).map_err(|err| {
        ComposeError {
            over_memory: heap.is_some() && matches!(err, ProfileScriptError::OutOfMemory(_)),
            ..failed(ConfigError::new(err.to_string()))
        }
    })?;
    drop(input);
    if let Some((cache, slot, key)) = cache {
        cache.write(
            &slot,
            &format!("{key}\n{}", output.as_deref().unwrap_or_default()),
        );
    }
    let made = output
        .as_deref()
        .map(script_output)
        .transpose()
        .map_err(failed)?;
    Ok(made.unwrap_or(document))
}

#[cfg(not(feature = "script"))]
fn scripted(
    _: &dyn Host,
    _: &Recipe,
    _: &str,
    _: ParsedDocument,
    _: &[u8],
) -> Result<ParsedDocument, ComposeError> {
    let error = ConfigError::new("this build of the core runs no scripts");
    Err(ComposeError::at_script(error))
}

#[cfg(feature = "script")]
fn cache_key(source: &[u8], code: &[u8], build: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(source);
    hasher.update(Sha256::digest(code));
    hasher.update(build.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(feature = "script")]
fn cache_slot(source: &str) -> String {
    let name = hex::encode(Sha256::digest(source.as_bytes()));
    format!("{CACHE_DIR}/{}.json", name.get(..32).unwrap_or(&name))
}

/// The output kept under `key`: its first line is the key, and an empty rest is a script that
/// kept its input. One that no longer reads is not kept.
#[cfg(feature = "script")]
fn cached(bytes: Vec<u8>, key: &str) -> Option<Option<ParsedDocument>> {
    let text = String::from_utf8(bytes).ok()?;
    let (line, body) = text.split_once('\n')?;
    if line != key {
        return None;
    }
    if body.is_empty() {
        return Some(None);
    }
    concord_config::compose::script_output(body).ok().map(Some)
}

/// Points every provider read from a file or a URL at a file of its own under `dir`, named for
/// the provider and its URL, so a source cannot make the core write where it chooses.
fn confine_providers(root: &mut Map, dir: &str) {
    for (section, kind) in [("proxy-providers", "proxies"), ("rule-providers", "rules")] {
        let Some(Value::Object(providers)) = root.get_mut(section) else {
            continue;
        };
        for (name, provider) in providers.iter_mut() {
            let Value::Object(provider) = provider else {
                continue;
            };
            if provider.get("type").and_then(Value::as_str) == Some("inline") {
                continue;
            }
            let key = match provider.get("url").and_then(Value::as_str) {
                Some(url) if !url.is_empty() => format!("{name}@{url}"),
                _ => format!("{section}/{name}"),
            };
            let file = hex::encode(Md5::digest(key.as_bytes()));
            provider.insert("path".into(), Value::String(format!("{dir}/{kind}/{file}")));
        }
    }
}
