//! A recipe: how a host makes one config from a source file, an optional script over it and a patch.

mod entry;
mod outbound;
mod patch;
mod pointer;
mod project;
mod restrict;
mod script_io;
#[cfg(test)]
mod tests;

use serde::Deserialize;
use serde_json::Value;

use crate::error::{ConfigError, Result};
use crate::yaml::ParsedDocument;

pub use entry::{Condition, Edit, PatchEntry};
pub use patch::apply_patch;
pub use pointer::{Pointer, text_of};
pub use project::{Projection, project};
pub use restrict::{restrict_source, withhold_host_effects};
pub use script_io::{script_input, script_output};

fn enabled() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Recipe {
    pub source: Source,
    pub script: Option<String>,
    #[serde(default)]
    pub patch: Vec<PatchEntry>,
    pub providers: Option<String>,
    #[serde(default = "enabled")]
    pub host_effects: bool,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Source {
    pub path: String,
    #[serde(default = "enabled")]
    pub inbounds: bool,
    #[serde(default = "enabled")]
    pub system: bool,
}

impl Recipe {
    pub fn from_value(value: Value) -> Result<Recipe> {
        serde_json::from_value(value).map_err(|err| ConfigError::new(format!("compose: {err}")))
    }
}

type Losses = Vec<(&'static [&'static str], usize)>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub inbounds: usize,
    pub removed: Vec<String>,
    pub host_effects: Vec<String>,
    pub unresolved: Vec<String>,
}

fn note(list: &mut Vec<String>, pointer: String) {
    if !list.contains(&pointer) {
        list.push(pointer);
    }
}

/// The document of a source file, with what it defines only as anchors left out.
pub fn read_document(bytes: &[u8]) -> Result<ParsedDocument> {
    let mut document = crate::raw::parse_encrypted_document(bytes, None)?;
    crate::raw::strip_anchored_templates(&mut document.root, &document.anchored);
    document.anchored.clear();
    Ok(document)
}
