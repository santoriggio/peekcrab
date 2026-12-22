use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use hudsucker::hyper::HeaderMap;
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::mask;

const LOG_DIR: &str = "logs";

/// Session logs live next to the crate, not the process working directory.
pub fn project_logs_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(LOG_DIR)
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HeaderPair {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct Record {
    pub timestamp: String,
    pub started: Instant,
    pub client_ip: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub request_headers: Vec<HeaderPair>,
    pub response_headers: Vec<HeaderPair>,
    pub bypass: bool,
}

#[derive(Serialize)]
struct Event {
    timestamp: String,
    client_ip: String,
    method: String,
    url: String,
    status: Option<u16>,
    duration_ms: u64,
    request_headers: Vec<HeaderPair>,
    response_headers: Vec<HeaderPair>,
    #[serde(skip_serializing_if = "is_false")]
    bypass: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

enum Message {
    Line(String),
    Shutdown,
}

#[derive(Clone)]
pub struct SessionLog {
    inner: Arc<Inner>,
}

struct Inner {
    tx: Sender<Message>,
    join: Mutex<Option<JoinHandle<()>>>,
    path: PathBuf,
    raw: bool,
    closed: AtomicBool,
    failed: Arc<AtomicBool>,
}

impl SessionLog {
    pub fn open(dir: &Path, raw: bool) -> Result<Self, Error> {
        Self::open_at(dir, OffsetDateTime::now_utc(), raw)
    }

    pub(crate) fn open_at(dir: &Path, now: OffsetDateTime, raw: bool) -> Result<Self, Error> {
        ensure_private_dir(dir)?;
        let (path, file) = create_log_file(dir, &file_stem(now))?;
        let (tx, rx) = mpsc::channel();
        let failed = Arc::new(AtomicBool::new(false));
        let writer_failed = Arc::clone(&failed);
        let join = thread::Builder::new()
            .name("peekcrab-log".into())
            .spawn(move || write_loop(file, rx, writer_failed))
            .map_err(|source| Error::Io {
                path: path.clone(),
                source,
            })?;
        Ok(Self {
            inner: Arc::new(Inner {
                tx,
                join: Mutex::new(Some(join)),
                path,
                raw,
                closed: AtomicBool::new(false),
                failed,
            }),
        })
    }

    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    pub fn record(&self, record: Record) {
        if self.inner.closed.load(Ordering::Relaxed) {
            return;
        }
        let event = Event {
            timestamp: record.timestamp,
            client_ip: record.client_ip,
            method: record.method,
            url: mask::maybe_mask_url(&record.url, self.inner.raw),
            status: record.status,
            duration_ms: record.started.elapsed().as_millis() as u64,
            request_headers: record.request_headers,
            response_headers: record.response_headers,
            bypass: record.bypass,
        };
        match serde_json::to_string(&event) {
            Ok(line) => {
                if self.inner.tx.send(Message::Line(line)).is_err() {
                    self.note_failure("session log writer stopped");
                }
            }
            Err(error) => self.note_failure(&format!("could not serialize session log: {error}")),
        }
    }

    /// Drain queued lines and stop the writer. Does not wait for sender clones.
    pub fn shutdown(&self) {
        self.inner.closed.store(true, Ordering::Relaxed);
        let _ = self.inner.tx.send(Message::Shutdown);
        if let Some(join) = self
            .inner
            .join
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let _ = join.join();
        }
    }

    fn note_failure(&self, message: &str) {
        if !self.inner.failed.swap(true, Ordering::Relaxed) {
            eprintln!("error: {message}");
        }
    }
}

pub fn now_timestamp() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

pub fn collect_headers(headers: &HeaderMap, raw: bool) -> Vec<HeaderPair> {
    headers
        .iter()
        .map(|(name, value)| {
            let text = match value.to_str() {
                Ok(text) => text.to_string(),
                Err(_) => String::from_utf8_lossy(value.as_bytes()).into_owned(),
            };
            HeaderPair {
                name: name.as_str().to_string(),
                value: mask::mask_header(name.as_str(), &text, raw),
            }
        })
        .collect()
}

fn write_loop(mut file: File, rx: Receiver<Message>, failed: Arc<AtomicBool>) {
    while let Ok(message) = rx.recv() {
        match message {
            Message::Line(line) => write_line(&mut file, &line, &failed),
            Message::Shutdown => {
                while let Ok(pending) = rx.try_recv() {
                    if let Message::Line(line) = pending {
                        write_line(&mut file, &line, &failed);
                    }
                }
                let _ = file.flush();
                break;
            }
        }
    }
}

fn write_line(file: &mut File, line: &str, failed: &AtomicBool) {
    if writeln!(file, "{line}").and_then(|_| file.flush()).is_err()
        && !failed.swap(true, Ordering::Relaxed)
    {
        eprintln!("error: could not write session log");
    }
}

fn file_stem(now: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}-{:02}-{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

fn ensure_private_dir(dir: &Path) -> Result<(), Error> {
    if dir.exists() {
        if !dir.is_dir() {
            return Err(Error::io(
                dir,
                io::Error::new(io::ErrorKind::AlreadyExists, "path is not a directory"),
            ));
        }
    } else {
        DirBuilder::new()
            .mode(0o700)
            .create(dir)
            .map_err(|source| Error::io(dir, source))?;
    }
    let mut permissions = fs::metadata(dir)
        .map_err(|source| Error::io(dir, source))?
        .permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(dir, permissions).map_err(|source| Error::io(dir, source))?;
    Ok(())
}

fn create_log_file(dir: &Path, stem: &str) -> Result<(PathBuf, File), Error> {
    for index in 1.. {
        let name = if index == 1 {
            format!("{stem}.jsonl")
        } else {
            format!("{stem}-{index}.jsonl")
        };
        let path = dir.join(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => {
                let mut permissions = file
                    .metadata()
                    .map_err(|source| Error::io(&path, source))?
                    .permissions();
                permissions.set_mode(0o600);
                fs::set_permissions(&path, permissions)
                    .map_err(|source| Error::io(&path, source))?;
                return Ok((path, file));
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => return Err(Error::io(&path, source)),
        }
    }
    unreachable!("log file index does not exhaust")
}

#[derive(Debug)]
pub enum Error {
    Io { path: PathBuf, source: io::Error },
}

impl Error {
    fn io(path: &Path, source: io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(
                    formatter,
                    "could not create session log {}: {source}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "peekcrab-logs-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .expect("clock")
                    .as_nanos()
            ));
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    fn sample(url: &str, status: Option<u16>, bypass: bool) -> Record {
        Record {
            timestamp: "2026-12-22T09:16:00.123Z".to_string(),
            started: Instant::now(),
            client_ip: "192.168.1.50".to_string(),
            method: "GET".to_string(),
            url: url.to_string(),
            status,
            request_headers: vec![HeaderPair {
                name: "authorization".to_string(),
                value: mask::mask_header("authorization", "Bearer secret", false),
            }],
            response_headers: Vec::new(),
            bypass,
        }
    }

    fn fixed_time() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_798_000_000).expect("timestamp")
    }

    #[test]
    fn project_logs_dir_is_under_the_crate_root() {
        assert_eq!(
            project_logs_dir(),
            Path::new(env!("CARGO_MANIFEST_DIR")).join("logs")
        );
    }

    #[test]
    fn creates_private_log_and_writes_masked_json() {
        let dir = TempDir::new();
        let log = SessionLog::open_at(dir.path(), fixed_time(), false).expect("open");
        assert_eq!(mode(dir.path()), 0o700);
        assert_eq!(mode(log.path()), 0o600);
        log.record(sample(
            "https://example.com/?access_token=abc",
            Some(200),
            false,
        ));
        log.shutdown();
        let text = fs::read_to_string(log.path()).expect("read");
        let value: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
        assert_eq!(value["timestamp"], "2026-12-22T09:16:00.123Z");
        assert_eq!(value["url"], "https://example.com/?access_token=***");
        assert_eq!(value["status"], 200);
        assert_eq!(value["request_headers"][0]["value"], "***");
        assert!(value.get("bypass").is_none());
    }

    #[test]
    fn raw_keeps_secrets_and_websocket_status_is_null() {
        let dir = TempDir::new();
        let log = SessionLog::open_at(dir.path(), fixed_time(), true).expect("open");
        let mut record = sample("https://example.com/?access_token=abc", None, false);
        record.request_headers[0].value = "Bearer secret".to_string();
        log.record(record);
        log.shutdown();
        let text = fs::read_to_string(log.path()).expect("read");
        let value: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
        assert_eq!(value["url"], "https://example.com/?access_token=abc");
        assert!(value["status"].is_null());
        assert_eq!(value["request_headers"][0]["value"], "Bearer secret");
    }

    #[test]
    fn shutdown_drains_while_sender_clones_are_alive() {
        let dir = TempDir::new();
        let log = SessionLog::open_at(dir.path(), fixed_time(), false).expect("open");
        let clone = log.clone();
        log.record(sample("https://example.com/", Some(200), false));
        log.record(sample("https://example.com/two", Some(204), false));
        log.shutdown();
        let text = fs::read_to_string(log.path()).expect("read");
        assert_eq!(text.lines().count(), 2);
        drop(clone);
    }

    #[test]
    fn refuses_when_logs_path_is_a_file() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.path()).expect("dir");
        let blocked = dir.path().join("logs");
        fs::write(&blocked, "nope").expect("file");
        match SessionLog::open_at(&blocked, fixed_time(), false) {
            Ok(_) => panic!("blocked"),
            Err(error) => assert!(error.to_string().contains("could not create session log")),
        }
    }

    #[test]
    fn keeps_repeated_headers() {
        let mut headers = HeaderMap::new();
        headers.append("cookie", "a=1".parse().expect("cookie"));
        headers.append("cookie", "b=2".parse().expect("cookie"));
        let pairs = collect_headers(&headers, false);
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0].value, "***");
        assert_eq!(pairs[1].value, "***");
    }

    #[test]
    fn bypass_connect_sets_the_bypass_field() {
        let dir = TempDir::new();
        let log = SessionLog::open_at(dir.path(), fixed_time(), false).expect("open");
        let mut record = sample("example.com:443", Some(200), true);
        record.method = "CONNECT".to_string();
        log.record(record);
        log.shutdown();
        let text = fs::read_to_string(log.path()).expect("read");
        let value: serde_json::Value = serde_json::from_str(text.trim()).expect("json");
        assert_eq!(value["bypass"], true);
        assert_eq!(value["status"], 200);
    }

    #[test]
    fn picks_a_fresh_name_when_the_first_exists() {
        let dir = TempDir::new();
        fs::create_dir_all(dir.path()).expect("dir");
        let first = SessionLog::open_at(dir.path(), fixed_time(), false).expect("first");
        let second = SessionLog::open_at(dir.path(), fixed_time(), false).expect("second");
        assert_ne!(first.path(), second.path());
        first.shutdown();
        second.shutdown();
    }
}
