//! What a request reads and makes again before the config guard.

use super::*;
use crate::accepted::GeneralPatch;
use crate::compose::{Document, InForce, document_of};
use concord_config::ConfigError;

/// A request's source once its files are read.
pub(super) enum Requested {
    Profile(OwnProfile),
    Update(crate::compose::RecipeUpdate),
    Started,
    Replay(Option<Legacy>),
}

pub(super) struct OwnProfile {
    pub(super) input: candidate::Input,
    pub(super) recipe: Option<InForce>,
    pub(super) patch: GeneralPatch,
}

impl OwnProfile {
    fn of(input: candidate::Input, recipe: Option<InForce>) -> Self {
        OwnProfile {
            input,
            recipe,
            patch: GeneralPatch::default(),
        }
    }

    fn over_memory(&self) -> Option<String> {
        let candidate::Input::Profile(source) = &self.input else {
            return None;
        };
        match &**source {
            apply::Source::Composed(Err(err))
            | apply::Source::Whole(Ok(Document::Composed(Err(err), _)), _) => {
                err.over_memory.then(|| err.to_string())
            }
            _ => None,
        }
    }
}

impl Requested {
    /// A request's recipe left unsaved, which a reload of the start file then keeps.
    fn at_run_time(mut self) -> Self {
        if let Requested::Profile(own) = &mut self
            && let candidate::Input::Profile(source) = &own.input
            && matches!(**source, apply::Source::Started(_))
            && let Some(in_force) = &mut own.recipe
        {
            in_force.runtime = true;
        }
        self
    }
}

impl Engine {
    /// A start whose recipe has a script too large for this host runs the apply accepted last,
    /// if the home still holds it, and says so: nobody may be there to see it fail.
    pub(super) async fn started_or_last(
        &self,
        home: &Arc<HomeDir>,
        requested: Requested,
        running: Option<&Applied>,
    ) -> Result<(Requested, Option<crate::views::WarningView>), Failure> {
        let starts = running.is_none() && !self.profile_controller.load(Ordering::Relaxed);
        let over = match &requested {
            Requested::Profile(own) if starts => own.over_memory(),
            _ => None,
        };
        let Some(err) = over else {
            return Ok((requested, None));
        };
        let reader = Arc::clone(home);
        let reads = ops::on_parse_stack(move || crate::accepted::holds_accepted(&reader)).await?;
        if !reads {
            return Ok((requested, None));
        }
        let message = format!("{err}; the config accepted last runs instead");
        tracing::warn!("{message}");
        let warning = crate::views::WarningView::of_apply("compose_script", "/script", message);
        Ok((Requested::Replay(None), Some(warning)))
    }

    /// Reads what a request names before its apply is admitted, so no caller's file is waited
    /// for under the config guard. The home returned must still be in force at admission.
    pub(super) async fn read_source(
        &self,
        ticket: LifeTicket,
        source: ProfileSource,
    ) -> Result<(Requested, Option<Arc<HomeDir>>), Failure> {
        let profile = |source| {
            Requested::Profile(OwnProfile::of(
                candidate::Input::Profile(Box::new(source)),
                None,
            ))
        };
        Ok(match source {
            ProfileSource::Working => (profile(apply::Source::Working), None),
            ProfileSource::Started => (Requested::Started, None),
            ProfileSource::Text(bytes) => {
                let home = self.home_dir()?;
                let requested = self.replacement(&home, bytes, None, None, false).await?;
                (requested.at_run_time(), Some(home))
            }
            ProfileSource::File(ProfileFile { bytes, home, path }) => {
                let requested = self
                    .replacement(&home, bytes, Some(path), None, false)
                    .await?;
                (requested.at_run_time(), Some(home))
            }
            ProfileSource::Fallback { reason } => (
                Requested::Profile(OwnProfile::of(candidate::Input::Default(reason), None)),
                None,
            ),
            ProfileSource::Replay { legacy } => (Requested::Replay(legacy), None),
            ProfileSource::Recipe(recipe) => {
                self.life.still(ticket)?;
                let home = self.home_dir()?;
                let in_force = InForce {
                    recipe: recipe.relative_to(home.root()),
                    runtime: true,
                };
                self.recipe_source(in_force, GeneralPatch::default())
                    .await?
            }
            ProfileSource::Compose(update) => (Requested::Update(update), None),
            ProfileSource::Whole { path, sha256 } => {
                self.life.still(ticket)?;
                self.whole(path, sha256).await?
            }
        })
    }

    /// The config guard, with what `requested` makes again from the recipe in force read before
    /// it is taken, and read again while that recipe changed meanwhile.
    pub(super) async fn admitted_remade(
        &self,
        ticket: LifeTicket,
        requested: Requested,
        read_in: Option<Arc<HomeDir>>,
    ) -> Result<
        (
            tokio::sync::OwnedMutexGuard<super::Exclusive>,
            Requested,
            Option<Arc<HomeDir>>,
        ),
        Failure,
    > {
        let update = match requested {
            Requested::Update(update) => Some(update),
            Requested::Started => None,
            requested => return Ok((self.admitted(ticket).await?, requested, read_in)),
        };
        loop {
            self.life.still(ticket)?;
            let seen = (self.state.lock().await.applied.as_ref())
                .and_then(|applied| applied.recipe.clone());
            let keeps = update.is_some() || seen.as_ref().is_some_and(|seen| seen.runtime);
            let requested = update.clone().map_or(Requested::Started, Requested::Update);
            let made = self.remade(seen.as_deref(), requested).await;
            let state = self.admitted(ticket).await?;
            let recipe = (state.applied.as_ref()).and_then(|applied| applied.recipe.as_deref());
            if recipe != seen.as_deref() {
                continue;
            }
            let (mut made, read_in) = made?;
            if let (Requested::Profile(own), Some(applied), true) =
                (&mut made, state.applied.as_ref(), keeps)
            {
                own.patch = applied.patch.clone();
            }
            return Ok((state, made, read_in));
        }
    }

    /// An update over `in_force`, or a reload of what the core started from, which a recipe set
    /// at run time outranks.
    async fn remade(
        &self,
        in_force: Option<&InForce>,
        requested: Requested,
    ) -> Result<(Requested, Option<Arc<HomeDir>>), Failure> {
        let home = self.home_dir()?;
        let recipe = match (requested, in_force) {
            (Requested::Update(update), Some(in_force)) => {
                let update = update.relative_to(home.root());
                in_force.recipe.clone().updated(update)
            }
            (Requested::Update(_), None) => return Err(Failure::NoRecipe),
            (Requested::Started, Some(in_force)) if in_force.runtime => in_force.recipe.clone(),
            (Requested::Started, _) => return self.started().await,
            (requested, _) => return Ok((requested, None)),
        };
        let in_force = InForce {
            recipe,
            runtime: true,
        };
        self.recipe_source(in_force, GeneralPatch::default()).await
    }

    async fn started(&self) -> Result<(Requested, Option<Arc<HomeDir>>), Failure> {
        let StartedFrom { file, compose } = lock(&self.started_from).clone();
        let working = file.is_none();
        let (home, read) = self
            .read_in_home(move |home| {
                let update = compose
                    .map(|path| Ok((crate::compose::update_in_file(home, &path)?, path)))
                    .transpose()
                    .map_err(Failure::Config)?;
                let (read, path) = match file {
                    Some((scope, path)) => (
                        HomeDir::read_scoped(&scope, &path, ops::PROFILE_FILE_LIMIT),
                        path,
                    ),
                    None => {
                        let path = home.join("config.yaml");
                        (home.read_bounded(&path, ops::PROFILE_FILE_LIMIT), path)
                    }
                };
                read.map(|bytes| (bytes, path.clone(), update))
                    .map_err(|source| Failure::Open {
                        path: path.display().to_string(),
                        source,
                    })
            })
            .await?;
        let (bytes, path, update) = read?;
        let requested = self
            .replacement(&home, bytes, Some(path), update, working)
            .await?;
        Ok((requested, Some(home)))
    }

    /// A profile read whole from `path`. Unless the home confines it, a relative path is read
    /// from the working directory, and the recipe it holds is kept with paths from there.
    async fn whole(
        &self,
        path: String,
        sha256: Option<String>,
    ) -> Result<(Requested, Option<Arc<HomeDir>>), Failure> {
        let (home, read) = self
            .read_in_home(move |home| {
                let at = match home.is_elevated() {
                    true => Ok(PathBuf::from(&path)),
                    false => std::path::absolute(&path),
                };
                let read =
                    at.and_then(|at| Ok((home.read_caller(&at, ops::PROFILE_FILE_LIMIT)?, at)));
                let changed = |bytes: &[u8]| {
                    (sha256.as_deref()).is_some_and(|given| given != apply::profile_digest(bytes))
                };
                match read {
                    Ok((bytes, _)) if changed(&bytes) => Err(Failure::ProfileChanged { path }),
                    Ok(read) => Ok(read),
                    Err(source) => Err(Failure::Open { path, source }),
                }
            })
            .await?;
        let (bytes, at) = read?;
        let document = if bytes.is_empty() {
            Err(ConfigError::new("the profile is empty"))
        } else {
            self.document(&home, bytes.clone(), Some(at), None).await?
        };
        let recipe = document
            .as_ref()
            .ok()
            .and_then(|document| document.recipe().cloned());
        let input = candidate::Input::Profile(Box::new(apply::Source::Whole(document, bytes)));
        Ok((
            Requested::Profile(OwnProfile::of(input, recipe)),
            Some(home),
        ))
    }

    /// A profile sent whole or read from `path`, which replaces the working one, or is the
    /// `working` one and is not written back. Nor is a recipe written over a file it was made
    /// from, `update`'s included. One that is empty or does not read changes nothing.
    async fn replacement(
        &self,
        home: &Arc<HomeDir>,
        bytes: Vec<u8>,
        path: Option<PathBuf>,
        update: Option<(crate::compose::RecipeUpdate, PathBuf)>,
        working: bool,
    ) -> Result<Requested, Failure> {
        if bytes.is_empty() {
            return Err(Failure::Config(ConfigError::new("the profile is empty")));
        }
        let (update, compose) = update.unzip();
        let inputs = [path.clone(), compose];
        let document = self
            .document(home, bytes.clone(), path, update)
            .await?
            .map_err(Failure::Config)?;
        let recipe = document.recipe().cloned();
        let reads_working = recipe.as_ref().is_some_and(|in_force| {
            let recipe = &in_force.recipe;
            let named = [
                Some(&recipe.source.path),
                recipe.script.as_ref(),
                recipe.providers.as_ref(),
            ];
            let named = named.into_iter().flatten().map(PathBuf::from);
            let target = home.join("config.yaml");
            let mut read = named.chain(inputs.into_iter().flatten());
            read.any(|file| home.same_file(file, &target))
        });
        let source = if working || reads_working {
            apply::Source::Started(document)
        } else {
            // A recipe is kept with its paths read where it was, as the working profile is not.
            let text = match &recipe {
                Some(in_force) => {
                    serde_json::to_vec(&serde_json::json!({"compose": in_force.recipe}))
                        .map_err(|err| Failure::core(err.to_string()))?
                }
                None => bytes,
            };
            apply::Source::Replacement { document, text }
        };
        let input = candidate::Input::Profile(Box::new(source));
        Ok(Requested::Profile(OwnProfile::of(input, recipe)))
    }

    async fn document(
        &self,
        home: &Arc<HomeDir>,
        bytes: Vec<u8>,
        path: Option<PathBuf>,
        update: Option<crate::compose::RecipeUpdate>,
    ) -> Result<Result<Document, ConfigError>, Failure> {
        let home = Arc::clone(home);
        let host = self.shared.host.clone();
        ops::on_parse_stack(move || {
            let dir = path
                .as_deref()
                .and_then(std::path::Path::parent)
                .unwrap_or(home.root());
            crate::compose::in_home(&home, &host, |reads| {
                document_of(reads, (&bytes, path.as_deref(), dir), update.as_ref())
            })
        })
        .await
    }

    fn home_dir(&self) -> Result<Arc<HomeDir>, Failure> {
        self.home()
            .ok_or_else(|| Failure::core("the engine is not initialized"))
    }

    async fn recipe_source(
        &self,
        in_force: InForce,
        patch: GeneralPatch,
    ) -> Result<(Requested, Option<Arc<HomeDir>>), Failure> {
        let home = self.home_dir()?;
        let maker = Arc::clone(&home);
        let recipe = in_force.recipe.clone();
        let host = self.shared.host.clone();
        let made = ops::on_parse_stack(move || {
            crate::compose::in_home(&maker, &host, |reads| {
                crate::compose::compose(reads, &recipe, None)
            })
        })
        .await?;
        let input = candidate::Input::Profile(Box::new(apply::Source::Composed(made)));
        let requested = OwnProfile {
            input,
            recipe: Some(in_force),
            patch,
        };
        Ok((Requested::Profile(requested), Some(home)))
    }
}
