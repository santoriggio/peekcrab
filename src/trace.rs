use std::io::{self, Write};

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

use crate::mask;

/// Fallback when `RUST_LOG` is unset or invalid. hudsucker stays at info so a
/// TLS handshake error still carries the CONNECT span, including host:port.
pub const fn default_log_filter() -> &'static str {
    "error,hudsucker=info"
}

pub fn init(raw: bool) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_log_filter()));
    tracing_subscriber::fmt()
        .with_writer(MaskingMakeWriter { raw })
        .with_env_filter(filter)
        .init();
}

#[derive(Clone, Copy)]
struct MaskingMakeWriter {
    raw: bool,
}

impl<'a> MakeWriter<'a> for MaskingMakeWriter {
    type Writer = MaskingWriter;

    fn make_writer(&'a self) -> Self::Writer {
        MaskingWriter {
            raw: self.raw,
            buf: Vec::new(),
        }
    }
}

struct MaskingWriter {
    raw: bool,
    buf: Vec<u8>,
}

impl MaskingWriter {
    fn flush_complete_lines(&mut self) -> io::Result<()> {
        while let Some(index) = self.buf.iter().position(|byte| *byte == b'\n') {
            let line = self.buf.drain(..=index).collect::<Vec<_>>();
            self.write_masked(&line)?;
        }
        Ok(())
    }

    fn write_masked(&self, bytes: &[u8]) -> io::Result<()> {
        let text = String::from_utf8_lossy(bytes);
        let masked = mask::maybe_mask_text(&text, self.raw);
        io::stderr().write_all(masked.as_bytes())
    }
}

impl Write for MaskingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        self.flush_complete_lines()?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_complete_lines()?;
        if !self.buf.is_empty() {
            let rest = std::mem::take(&mut self.buf);
            self.write_masked(&rest)?;
        }
        io::stderr().flush()
    }
}

impl Drop for MaskingWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_errors_and_hudsucker_info() {
        assert_eq!(default_log_filter(), "error,hudsucker=info");
    }
}
