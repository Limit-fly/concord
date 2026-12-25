//! A profile script: `main(config)` over a whole profile as JSON, with `console` and nothing
//! else of the host.

use std::cell::Cell;
use std::time::{Duration, Instant};

use rquickjs::{CatchResultExt, CaughtError, Context, Function, Promise, Runtime, Value};

const ENTRY: &str = "main";

const MEMORY_PER_INPUT_BYTE: usize = 16;
const MEMORY_FLOOR: usize = 256 << 20;
const OUTPUT_PER_INPUT_BYTE: usize = 2;
const OUTPUT_FLOOR: usize = 64 << 20;
const INPUT_BYTES_PER_SECOND: usize = 2 << 20;
const TIME_FLOOR: Duration = Duration::from_secs(10);
const MAX_CONSOLE_LINES: usize = 256;

const CONSOLE: &str = r#"(() => {
  const log = globalThis.__log;
  delete globalThis.__log;
  const text = (values) => values.map((value) => {
    if (typeof value === "string") return value;
    try { return JSON.stringify(value) ?? String(value); } catch { return String(value); }
  }).join(" ");
  globalThis.console = Object.fromEntries(
    ["log", "info", "warn", "error", "debug", "trace"].map((level) => [level, (...values) => log(level, text(values))]),
  );
})();"#;

/// What one run may take: the script blocks the config it makes, so a run that never ends
/// would leave the host without one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Budget {
    memory: usize,
    output: usize,
    time: Duration,
}

/// Why a profile script made nothing.
#[derive(Debug, thiserror::Error)]
pub enum ProfileScriptError {
    #[error("{0}")]
    OutOfMemory(String),
    #[error("{0}")]
    Failed(String),
}

impl From<String> for ProfileScriptError {
    fn from(message: String) -> Self {
        ProfileScriptError::Failed(message)
    }
}

impl Budget {
    fn within(self, heap: Option<usize>) -> Budget {
        Budget {
            memory: heap.map_or(self.memory, |heap| self.memory.min(heap)),
            ..self
        }
    }

    fn for_input(bytes: usize) -> Budget {
        let seconds = u64::try_from(bytes / INPUT_BYTES_PER_SECOND).unwrap_or(u64::MAX);
        Budget {
            memory: bytes
                .saturating_mul(MEMORY_PER_INPUT_BYTE)
                .max(MEMORY_FLOOR),
            output: bytes
                .saturating_mul(OUTPUT_PER_INPUT_BYTE)
                .max(OUTPUT_FLOOR),
            time: Duration::from_secs(seconds).max(TIME_FLOOR),
        }
    }
}

/// Runs `main(config)` of `script` over `config`, a JSON object. `None`: `main` returned
/// `undefined` or `null`, which keeps the config as given, whatever it did to its argument.
/// `heap` is the most the host lets it take.
pub fn run_profile_script(
    name: &str,
    script: &[u8],
    config: &str,
    heap: Option<usize>,
) -> Result<Option<String>, ProfileScriptError> {
    let budget = Budget::for_input(config.len()).within(heap);
    run(name, script, config, budget)
}

fn run(
    name: &str,
    script: &[u8],
    config: &str,
    budget: Budget,
) -> Result<Option<String>, ProfileScriptError> {
    let fail = |err: rquickjs::Error| match err {
        // A heap too small for the engine's own objects.
        rquickjs::Error::Allocation => ProfileScriptError::OutOfMemory(over_memory(budget.memory)),
        err => ProfileScriptError::Failed(err.to_string()),
    };
    let runtime = Runtime::new().map_err(fail)?;
    runtime.set_memory_limit(budget.memory);
    let deadline = Instant::now() + budget.time;
    runtime.set_interrupt_handler(Some(Box::new(move || Instant::now() >= deadline)));
    let context = Context::full(&runtime).map_err(fail)?;
    context.with(|ctx| {
        let explain = |error: CaughtError<'_>| describe(error, budget.memory);
        install_console(&ctx, name).catch(&ctx).map_err(explain)?;
        ctx.eval::<Value<'_>, _>(script)
            .catch(&ctx)
            .map_err(explain)?;
        // A top-level `const main` is a lexical binding, not a property of the global object.
        let entry: Function<'_> = ctx
            .eval(ENTRY.as_bytes())
            .map_err(|_| format!("script does not define {ENTRY}()"))?;
        let parsed: Value<'_> = ctx.json_parse(config).catch(&ctx).map_err(|error| {
            out_of_memory(&error, budget.memory)
                .unwrap_or_else(|| "profile is not valid JSON".to_string().into())
        })?;
        let result: Value<'_> = entry.call((parsed,)).catch(&ctx).map_err(explain)?;
        let result = match result.as_promise() {
            Some(promise) => settle(promise).catch(&ctx).map_err(|error| match error {
                CaughtError::Error(rquickjs::Error::WouldBlock) => {
                    format!("{ENTRY}() returned a Promise that did not settle").into()
                }
                other => explain(other),
            })?,
            None => result,
        };
        if result.is_undefined() || result.is_null() {
            return Ok(None);
        }
        let json = ctx
            .json_stringify(result)
            .catch(&ctx)
            .map_err(explain)?
            .ok_or_else(|| format!("{ENTRY}() returned a value that is not JSON"))?;
        let text = json
            .to_string()
            .map_err(|error| match error {
                rquickjs::Error::Unknown => rquickjs::Error::Exception,
                other => other,
            })
            .catch(&ctx)
            .map_err(explain)?;
        if text.len() > budget.output {
            let most = budget.output >> 20;
            return Err(format!("{ENTRY}() output exceeds {most} MiB").into());
        }
        Ok(Some(text))
    })
}

/// A job that throws fails the run only when `promise` never settles.
fn settle<'js>(promise: &Promise<'js>) -> rquickjs::Result<Value<'js>> {
    let ctx = promise.ctx();
    let mut failed = None;
    loop {
        match promise.finish() {
            Err(rquickjs::Error::Exception) => {
                let thrown = ctx.catch();
                if let Some(settled) = promise.result() {
                    return settled;
                }
                failed.get_or_insert(thrown);
            }
            Err(rquickjs::Error::WouldBlock) => {
                return Err(match failed {
                    Some(thrown) => ctx.throw(thrown),
                    None => rquickjs::Error::WouldBlock,
                });
            }
            settled => return settled,
        }
    }
}

fn install_console(ctx: &rquickjs::Ctx<'_>, name: &str) -> rquickjs::Result<()> {
    let name = name.to_string();
    let lines = Cell::new(0usize);
    let log = move |level: String, text: rquickjs::CString<'_>| {
        if lines.replace(lines.get() + 1) >= MAX_CONSOLE_LINES {
            return;
        }
        let line = super::run::console_line(text.as_bytes());
        match level.as_str() {
            "debug" => tracing::debug!("[profile script] {name}: {line}"),
            "warn" => tracing::warn!("[profile script] {name}: {line}"),
            "error" => tracing::error!("[profile script] {name}: {line}"),
            _ => tracing::info!("[profile script] {name}: {line}"),
        }
    };
    ctx.globals()
        .set("__log", Function::new(ctx.clone(), log)?)?;
    ctx.eval::<(), _>(CONSOLE)
}

fn over_memory(limit: usize) -> String {
    format!("script ran out of memory (limit {} MiB)", limit >> 20)
}

fn out_of_memory(error: &CaughtError<'_>, limit: usize) -> Option<ProfileScriptError> {
    let message = over_memory(limit);
    let message = match error {
        CaughtError::Exception(exception)
            if exception
                .get::<_, String>("name")
                .is_ok_and(|name| name == "InternalError")
                && exception.message().as_deref() == Some("out of memory") =>
        {
            message
        }
        // QuickJS throws null when it cannot even allocate the error.
        CaughtError::Value(value) if value.is_null() => message + ", or threw null",
        _ => return None,
    };
    Some(ProfileScriptError::OutOfMemory(message))
}

fn describe(error: CaughtError<'_>, memory: usize) -> ProfileScriptError {
    if let Some(message) = out_of_memory(&error, memory) {
        return message;
    }
    let message = match error {
        CaughtError::Exception(exception) => {
            let message = exception.message().unwrap_or_else(|| exception.to_string());
            match exception.stack() {
                Some(stack) if !stack.trim().is_empty() => format!("{message}\n{}", stack.trim()),
                _ => message,
            }
        }
        other => other.to_string(),
    };
    message.into()
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
