//! The structured logs of `serve` (DESIGN.md "Logging").
//!
//! A log event must never hold user data, personal data or a secret. Each
//! new field needs a review against the rules of DESIGN.md "Logging".

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

/// The default filter. Dependencies log at `warn` only, because their
/// `info` and `debug` events have no review against DESIGN.md "Logging".
pub const DEFAULT_FILTER: &str = "warn,snailfish_relay=info";

/// The line format of the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    /// One human-readable line for each event.
    Text,
    /// One JSON object for each event, with the fields of the request span.
    Json,
}

/// The subscriber that `serve` uses, with `writer` as the output.
///
/// # Errors
///
/// A text that names the problem if `filter` is not a valid filter.
pub fn subscriber<W>(
    filter: &str,
    format: Format,
    writer: W,
) -> Result<Box<dyn tracing::Subscriber + Send + Sync>, String>
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let filter = EnvFilter::try_new(filter).map_err(|e| format!("--log: {e}"))?;
    let fmt = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .with_ansi(false);
    Ok(match format {
        Format::Text => Box::new(fmt.finish()),
        Format::Json => Box::new(
            fmt.json()
                .flatten_event(true)
                .with_current_span(true)
                .with_span_list(false)
                .finish(),
        ),
    })
}

/// Send the events of the process to stderr.
///
/// # Errors
///
/// A text that names the problem if `filter` is not valid, or if a
/// subscriber is already set.
pub fn init(filter: &str, format: Format) -> Result<(), String> {
    let s = subscriber(filter, format, std::io::stderr)?;
    tracing::subscriber::set_global_default(s).map_err(|e| format!("log: {e}"))
}
