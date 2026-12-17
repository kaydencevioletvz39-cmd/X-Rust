//! Xray-compatible access and error logging.
//!
//! `log.access` and `log.error` select files (or `stdout` / `stderr`); the
//! access line layout matches Xray-core's `common/log.AccessMessage`
//! (`from <src> accepted tcp:<host>:<port> [<inbound> >> <outbound>] email:
//! <email>`) so that XrayR's `common/accesslog.rs` sentence parser can read
//! the traffic:
//!
//! ```text
//! 2026/12/16 10:17:18 from 127.0.0.1:51234 accepted tcp:example.com:443 [socks >> proxy] email: alice@example.com
//! ```
//!
//! Timestamps are written in UTC with Xray's `YYYY/MM/DD HH:MM:SS` layout
//! (Xray itself uses local time; the layout, not the zone, is what parsers
//! rely on).
//!
//! Log files are opened lazily in append mode on the first write. A file that
//! disappears or shrinks underneath the process (logrotate moved it away or it
//! was truncated) is reopened automatically, and `LoggerService.RestartLogger`
//! (gRPC) calls [`Logs::reopen`] to close and reopen both files on demand.

use crate::config::LogConfig;
use anyhow::{bail, Result};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing_subscriber::fmt::MakeWriter;

/// How often an externally rotated/truncated file is detected while writing.
const ROTATION_CHECK_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogTarget {
    Disabled,
    Stdout,
    Stderr,
    File(PathBuf),
}

impl LogTarget {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        match trimmed {
            "" | "none" => LogTarget::Disabled,
            "stdout" | "-" => LogTarget::Stdout,
            "stderr" => LogTarget::Stderr,
            other => LogTarget::File(PathBuf::from(other)),
        }
    }

    pub fn is_enabled(&self) -> bool {
        !matches!(self, LogTarget::Disabled)
    }
}

struct FileState {
    file: Option<File>,
    offset: u64,
    last_rotation_check: Instant,
}

/// One log sink: a file that can be reopened, or stdout/stderr.
pub struct LogHandle {
    target: LogTarget,
    state: Mutex<FileState>,
}

impl LogHandle {
    fn new(target: LogTarget) -> Self {
        Self {
            target,
            state: Mutex::new(FileState {
                file: None,
                offset: 0,
                last_rotation_check: Instant::now(),
            }),
        }
    }

    pub fn target(&self) -> &LogTarget {
        &self.target
    }

    pub fn path(&self) -> Option<&Path> {
        match &self.target {
            LogTarget::File(path) => Some(path.as_path()),
            _ => None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.target.is_enabled()
    }

    /// Closes the current handle; the next write opens the path again. Used by
    /// `LoggerService.RestartLogger` and on SIGHUP.
    pub fn reopen(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.file = None;
            state.offset = 0;
            state.last_rotation_check = Instant::now();
        }
    }

    fn write_bytes(&self, bytes: &[u8]) -> io::Result<()> {
        match &self.target {
            LogTarget::Disabled => Ok(()),
            LogTarget::Stdout => {
                let mut out = io::stdout().lock();
                out.write_all(bytes)?;
                out.flush()
            }
            LogTarget::Stderr => {
                let mut out = io::stderr().lock();
                out.write_all(bytes)?;
                out.flush()
            }
            LogTarget::File(_) => self.write_file(bytes),
        }
    }

    fn write_file(&self, bytes: &[u8]) -> io::Result<()> {
        let path = match &self.target {
            LogTarget::File(path) => path,
            _ => unreachable!("write_file is only called for file targets"),
        };
        let mut state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("log file state is poisoned"))?;
        if state.last_rotation_check.elapsed() >= ROTATION_CHECK_INTERVAL {
            state.last_rotation_check = Instant::now();
            let rotated = match std::fs::metadata(path) {
                Ok(meta) => meta.len() < state.offset,
                Err(_) => true,
            };
            if rotated && state.file.is_some() {
                state.file = None;
                state.offset = 0;
            }
        }
        if state.file.is_none() {
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            state.file = Some(file);
            state.offset = 0;
        }
        let file = state.file.as_mut().expect("log file is opened just above");
        file.write_all(bytes)?;
        file.flush()?;
        state.offset += bytes.len() as u64;
        Ok(())
    }
}

impl std::fmt::Debug for LogHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogHandle")
            .field("target", &self.target)
            .finish()
    }
}

/// Access + error sinks for the process. Cloning shares the underlying
/// handles so that `RestartLogger` affects every writer.
#[derive(Debug, Clone)]
pub struct Logs {
    access: Arc<LogHandle>,
    error: Arc<LogHandle>,
}

impl Logs {
    pub fn disabled() -> Self {
        Self {
            access: Arc::new(LogHandle::new(LogTarget::Disabled)),
            error: Arc::new(LogHandle::new(LogTarget::Disabled)),
        }
    }

    /// Validates the `log` section and builds the sinks. Files are not opened
    /// here: `x-rust check` must not create log files, so a missing parent
    /// directory is reported now and an unwritable file is reported on first
    /// write.
    pub fn from_config(cfg: &LogConfig) -> Result<Self> {
        parse_level(&cfg.loglevel)?;
        if cfg.dns_log {
            bail!(
                "log.dnsLog is not supported by this build (DNS query logging is not implemented)"
            );
        }
        let access = LogTarget::parse(&cfg.access);
        let error = LogTarget::parse(&cfg.error);
        for (name, target) in [("log.access", &access), ("log.error", &error)] {
            if let LogTarget::File(path) = target {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() && !parent.is_dir() {
                        bail!(
                            "{name}: parent directory \"{}\" does not exist",
                            parent.display()
                        );
                    }
                }
                if path.is_dir() {
                    bail!("{name}: \"{}\" is a directory, not a file", path.display());
                }
            }
        }
        Ok(Self {
            access: Arc::new(LogHandle::new(access)),
            error: Arc::new(LogHandle::new(error)),
        })
    }

    pub fn access(&self) -> &LogHandle {
        &self.access
    }

    pub fn error(&self) -> &LogHandle {
        &self.error
    }

    /// Closes and reopens both log files (the next write reopens them).
    pub fn reopen(&self) {
        self.access.reopen();
        self.error.reopen();
    }

    /// Writes one access-log line (a newline is appended) when access logging
    /// is configured. Write failures are reported on stderr and never abort
    /// the proxy connection.
    pub fn log_access(&self, line: &str) {
        if !self.access.is_enabled() {
            return;
        }
        let mut text = String::with_capacity(line.len() + 1);
        text.push_str(line);
        text.push('\n');
        if let Err(e) = self.access.write_bytes(text.as_bytes()) {
            eprintln!("x-rust: failed to write access log: {e}");
        }
    }

    pub fn access_logging_enabled(&self) -> bool {
        self.access.is_enabled()
    }
}

static GLOBAL_LOGS: OnceLock<Logs> = OnceLock::new();

/// Installs the process-wide log sinks from configuration (first caller wins)
/// and returns them. `Instance` and the tracing subscriber share this value,
/// so `RestartLogger` reopens the same files the kernel is writing to.
pub fn install(cfg: &LogConfig) -> Result<Logs> {
    let logs = Logs::from_config(cfg)?;
    let stored = GLOBAL_LOGS.get_or_init(|| logs);
    Ok(stored.clone())
}

/// The process-wide log sinks; disabled when `install` was never called
/// (library use and tests).
pub fn global() -> &'static Logs {
    GLOBAL_LOGS.get_or_init(Logs::disabled)
}

/// Maps an Xray `log.loglevel` value to a tracing filter directive. Xray
/// spells the warning level `"warning"`, tracing uses `"warn"`.
pub fn parse_level(level: &str) -> Result<&'static str> {
    match level.trim().to_ascii_lowercase().as_str() {
        "" | "info" => Ok("info"),
        "trace" => Ok("trace"),
        "debug" => Ok("debug"),
        "warning" | "warn" => Ok("warn"),
        "error" => Ok("error"),
        "none" | "off" => Ok("off"),
        other => bail!(
            "log.loglevel \"{other}\" is not supported by this build (supported: debug, info, warning, error, none)"
        ),
    }
}

/// A `tracing` writer that funnels formatted error-log output into the
/// reopenable error sink selected by `log.error`.
#[derive(Clone, Debug)]
pub struct LogWriter {
    handle: Arc<LogHandle>,
}

impl LogWriter {
    pub fn new(handle: Arc<LogHandle>) -> Self {
        Self { handle }
    }
}

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.handle.write_bytes(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogWriter {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Installs the tracing subscriber for `run`: `RUST_LOG` wins, otherwise
/// `log.loglevel`; formatted records go to the `log.error` sink when
/// configured, and to stderr otherwise. Also installs the shared [`Logs`]
/// used by the kernel for access logging.
pub fn init_tracing(cfg: &LogConfig) -> Result<()> {
    let logs = install(cfg)?;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        tracing_subscriber::EnvFilter::new(parse_level(&cfg.loglevel).unwrap_or("info"))
    });
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    let initialized = if logs.error().is_enabled() {
        builder
            .with_writer(LogWriter::new(logs.error.clone()))
            .try_init()
    } else {
        builder.try_init()
    };
    let _ = initialized;
    Ok(())
}

/// Current UTC time formatted like Xray's `log.Ldate|log.Ltime` prefix.
pub fn timestamp_now() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    timestamp(now.as_secs())
}

fn timestamp(unix_seconds: u64) -> String {
    let days = (unix_seconds / 86_400) as i64;
    let seconds_of_day = unix_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
        year,
        month,
        day,
        seconds_of_day / 3600,
        (seconds_of_day % 3600) / 60,
        seconds_of_day % 60
    )
}

/// Days since 1970-01-01 to a civil (year, month, day) date, after Howard
/// Hinnant's `civil_from_days` algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Everything needed for one access-log line. The Xray access-line grammar is
/// `from <src> accepted <net>:<host>:<port> [<in> >> <out>] email: <email>`;
/// rejected connections keep the same shape with an optional destination and
/// outbound tag.
#[derive(Debug, Clone)]
pub struct AccessRecord<'a> {
    pub src: Option<SocketAddr>,
    pub accepted: bool,
    pub network: &'a str,
    /// Destination as `host:port`; `None` when it is unknown (handshake
    /// failure).
    pub dest: Option<&'a str>,
    pub inbound: &'a str,
    pub outbound: Option<&'a str>,
    pub email: Option<&'a str>,
}

/// Renders one access-log line without the trailing newline.
pub fn format_access(record: &AccessRecord<'_>) -> String {
    let src = match record.src {
        Some(addr) => addr.to_string(),
        None => "unknown:0".to_owned(),
    };
    let status = if record.accepted {
        "accepted"
    } else {
        "rejected"
    };
    let mut line = format!("{} from {} {}", timestamp_now(), src, status);
    if let Some(dest) = record.dest {
        line.push(' ');
        line.push_str(record.network);
        line.push(':');
        line.push_str(dest);
    }
    line.push_str(" [");
    line.push_str(record.inbound);
    if let Some(outbound) = record.outbound {
        if !outbound.is_empty() {
            line.push_str(" >> ");
            line.push_str(outbound);
        }
    }
    line.push(']');
    line.push_str(" email: ");
    line.push_str(record.email.unwrap_or(""));
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_layout_matches_xray() {
        // 2026-12-16T02:17:18Z
        assert_eq!(timestamp(1_797_387_438), "2026/12/16 02:17:18");
        assert_eq!(timestamp(0), "1970/01/01 00:00:00");
    }

    #[test]
    fn accepted_line_is_parseable_by_xrayr() {
        let line = format_access(&AccessRecord {
            src: Some("127.0.0.1:54321".parse().unwrap()),
            accepted: true,
            network: "tcp",
            dest: Some("www.google.com:443"),
            inbound: "socks-in",
            outbound: Some("proxy"),
            email: Some("user@example.com"),
        });
        // Same shape as XrayR's parser tests: `<date> from <src> accepted
        // tcp:<host>:<port> [<in> >> <out>] email: <email>`.
        let tokens: Vec<&str> = line.split_whitespace().collect();
        // The date prefix is `YYYY/MM/DD` of the current UTC day; assert the
        // shape rather than a hard-coded date so the test does not rot.
        assert_eq!(tokens[0].len(), 10, "date token: {tokens:?}");
        assert_eq!(tokens[0].as_bytes()[4], b'/', "date token: {tokens:?}");
        assert_eq!(tokens[0].as_bytes()[7], b'/', "date token: {tokens:?}");
        assert_eq!(tokens[1].len(), 8, "time token: {tokens:?}");
        assert_eq!(tokens[1].as_bytes()[2], b':', "time token: {tokens:?}");
        assert_eq!(tokens[2], "from");
        assert_eq!(tokens[3], "127.0.0.1:54321");
        assert_eq!(tokens[4], "accepted");
        assert_eq!(tokens[5], "tcp:www.google.com:443");
        assert_eq!(tokens[6], "[socks-in");
        assert_eq!(tokens[7], ">>");
        assert_eq!(tokens[8], "proxy]");
        assert_eq!(tokens[9], "email:");
        assert_eq!(tokens[10], "user@example.com");
    }

    #[test]
    fn direct_and_rejected_lines_keep_the_grammar() {
        let direct = format_access(&AccessRecord {
            src: Some("10.0.0.1:2222".parse().unwrap()),
            accepted: true,
            network: "tcp",
            dest: Some("1.1.1.1:80"),
            inbound: "in",
            outbound: Some("direct"),
            email: None,
        });
        assert!(direct.contains(" accepted tcp:1.1.1.1:80 [in >> direct] email: "));

        let rejected = format_access(&AccessRecord {
            src: Some("10.0.0.1:2222".parse().unwrap()),
            accepted: false,
            network: "tcp",
            dest: Some("1.1.1.1:80"),
            inbound: "in",
            outbound: Some("proxy"),
            email: Some("a@b"),
        });
        assert!(rejected.contains(" rejected tcp:1.1.1.1:80 [in >> proxy] email: a@b"));
        let handshake_failure = format_access(&AccessRecord {
            src: None,
            accepted: false,
            network: "tcp",
            dest: None,
            inbound: "in",
            outbound: None,
            email: None,
        });
        assert!(handshake_failure.contains(" from unknown:0 rejected [in] email: "));
    }

    #[test]
    fn log_config_validation() {
        let ok = LogConfig::default();
        assert!(Logs::from_config(&ok).is_ok());
        assert_eq!(parse_level("warning").unwrap(), "warn");
        assert_eq!(parse_level("").unwrap(), "info");
        assert_eq!(parse_level("none").unwrap(), "off");
        assert!(parse_level("verbose").is_err());
        let dns = LogConfig {
            dns_log: true,
            ..LogConfig::default()
        };
        assert!(Logs::from_config(&dns).is_err());
        let bad_parent = LogConfig {
            access: "definitely/missing/dir/access.log".into(),
            ..LogConfig::default()
        };
        assert!(Logs::from_config(&bad_parent).is_err());
    }

    #[test]
    fn access_log_writes_and_reopens_file() {
        let dir = std::env::temp_dir().join(format!(
            "x-rust-accesslog-{}-{}",
            std::process::id(),
            timestamp_now().replace(['/', ' ', ':'], "-")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("access.log");
        let cfg = LogConfig {
            access: path.to_string_lossy().into_owned(),
            ..LogConfig::default()
        };
        let logs = Logs::from_config(&cfg).unwrap();
        logs.log_access("first line");
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "first line\n");

        // Simulate logrotate: rename the file away and reopen.
        std::fs::rename(&path, dir.join("access.log.1")).unwrap();
        logs.reopen();
        logs.log_access("second line");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second line\n");
        assert_eq!(
            std::fs::read_to_string(dir.join("access.log.1")).unwrap(),
            "first line\n"
        );

        // Simulate truncation without an explicit restart: the next write
        // notices the file shrank and starts a fresh file.
        std::fs::write(&path, b"x").unwrap();
        std::thread::sleep(ROTATION_CHECK_INTERVAL + Duration::from_millis(50));
        logs.log_access("third line");
        let rotated = std::fs::read_to_string(&path).unwrap();
        assert!(rotated.ends_with("third line\n"), "unexpected: {rotated:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
