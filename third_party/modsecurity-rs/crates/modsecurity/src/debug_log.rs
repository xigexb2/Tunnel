//! The debug log (`SecDebugLog`, `SecDebugLogLevel`).
//!
//! A rule set has one [`Logger`]: the level and the file the configuration
//! sets, and where the lines go. They go to the file, or to a [`DebugLog`]
//! that an embedder (or a test) gave the rule set to take the messages
//! itself. Writing happens through `&self` because one `Rules` (and
//! therefore one debug log) is shared by concurrent transactions.

use std::sync::Arc;

use crate::utils::shared_files::SharedFile;

/// Takes the lines of the debug log in place of the file of `SecDebugLog`
/// (`RulesBuilder::with_debug_log`). It is given the messages of the levels
/// that `SecDebugLogLevel` enables.
pub trait DebugLog: Send + Sync {
    /// Logs `msg` at `level` for the transaction `id` handling `uri`.
    fn write(&self, level: u8, id: &str, uri: &str, msg: &str);
}

/// Where the lines go.
#[derive(Default)]
enum Sink {
    /// Nowhere: no `SecDebugLog`, or one that could not be opened.
    #[default]
    None,
    /// The file of `SecDebugLog`.
    File(Arc<SharedFile>),
    Custom(Box<dyn DebugLog>),
    /// Kept in memory, for the tests.
    #[cfg(test)]
    Captured(crate::test_support::Captured),
}

/// The debug log of a rule set.
#[derive(Default)]
pub struct Logger {
    level: Option<u8>,
    file_name: Option<String>,
    sink: Sink,
}

impl Logger {
    /// A debug log whose lines go to `log`, whatever `SecDebugLog` says.
    pub fn custom(log: Box<dyn DebugLog>) -> Self {
        Logger { sink: Sink::Custom(log), ..Logger::default() }
    }

    /// A debug log of level 9 kept in memory.
    #[cfg(test)]
    pub fn captured(lines: crate::test_support::Captured) -> Self {
        Logger { sink: Sink::Captured(lines), level: Some(9), ..Logger::default() }
    }

    /// The lines of [`Self::captured`].
    #[cfg(test)]
    pub fn captured_lines(&self) -> Option<&crate::test_support::Captured> {
        match &self.sink {
            Sink::Captured(lines) => Some(lines),
            _ => None,
        }
    }

    /// `SecDebugLogLevel`, when set.
    #[cfg(test)]
    pub fn level(&self) -> Option<u8> {
        self.level
    }

    pub fn set_level(&mut self, level: u8) {
        self.level = Some(level);
    }

    /// `SecDebugLog`: the log file, when set.
    pub fn file(&self) -> Option<&str> {
        self.file_name.as_deref()
    }

    /// Without a file when it cannot be opened.
    pub fn set_file(&mut self, file_name: &str) -> Result<(), String> {
        self.file_name = None;
        if matches!(self.sink, Sink::None | Sink::File(_)) {
            // The previous file is released before the new one is opened
            // (it is reopened if it is the same and nothing else holds it).
            self.sink = Sink::None;
            self.sink = Sink::File(SharedFile::open(file_name)?);
        }
        self.file_name = Some(file_name.to_string());
        Ok(())
    }

    /// Whether messages of `level` are logged (what the `ms_dbg` macros
    /// check before formatting a message): never without a place to write
    /// them to.
    pub fn enabled(&self, level: u8) -> bool {
        self.level.is_some_and(|l| l >= level) && !matches!(self.sink, Sink::None)
    }

    /// Logs `msg` at `level` for the transaction `id` handling `uri`.
    pub fn write(&self, level: u8, id: &str, uri: &str, msg: &str) {
        if !self.enabled(level) {
            return;
        }
        match &self.sink {
            Sink::None => {}
            // Write errors are ignored.
            Sink::File(file) => drop(file.write(format!("[{}] [{}] [{}] {}\n", id, uri, level, msg).as_bytes())),
            Sink::Custom(log) => log.write(level, id, uri, msg),
            #[cfg(test)]
            Sink::Captured(lines) => lines.push(level, msg),
        }
    }

    /// Takes the file and the level of `from` where this one has none.
    pub(crate) fn merge(&mut self, from: &Logger) -> Result<(), String> {
        if let (Some(file), None) = (from.file(), self.file()) {
            self.set_file(file)?;
        }
        if let (Some(level), None) = (from.level, self.level) {
            self.level = Some(level);
        }
        Ok(())
    }

    /// Takes the file and the level that `later` sets.
    pub(crate) fn replace_set(&mut self, later: &Logger) -> Result<(), String> {
        if let Some(file) = later.file() {
            self.set_file(file)?;
        }
        if later.level.is_some() {
            self.level = later.level;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_file_nothing_is_logged() {
        let mut log = Logger::default();
        log.set_level(9);
        assert!(!log.enabled(1));
        // One that cannot be opened is none, and a merge can give another.
        assert!(log.set_file("/nonexistent-dir/debug.log").is_err());
        assert!(!log.enabled(1) && log.file().is_none());
        let mut from = Logger::default();
        from.set_file("/dev/null").unwrap();
        log.merge(&from).unwrap();
        assert!(log.enabled(9) && log.file() == Some("/dev/null"));
    }
}
