//! The parallel audit log writer: saves every entry into its own file
//! under `SecAuditLogStorageDir`, and an index line into `SecAuditLog` /
//! `SecAuditLog2`.

use crate::audit_log::format;
use std::fs::OpenOptions;
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::utils::hash::md5_hex;

use crate::audit_log::writer::Writer;
use crate::audit_log::{AuditLog, Parts};
use crate::transaction::Transaction;
use crate::utils::shared_files::SharedFile;
use crate::utils::system::{create_dir, io_reason, strftime_local};

/// Where the entry of a transaction is stored: a directory per day, in
/// it a directory per minute, and in that a file named after the second
/// and the request id (all from the time the transaction was created):
///
/// `/20150710/20150710-1353/20150710-135353-143654723362.584244`
struct EntryPaths {
    /// `/20150710`
    day: String,
    /// `/20150710/20150710-1353`
    minute: String,
    /// `/20150710/20150710-1353/20150710-135353`: the file name up to the
    /// request id.
    second: String,
}

/// The subpaths of an entry for the time `t` (local time).
fn entry_paths(t: i64) -> EntryPaths {
    let day = strftime_local(t, "/%Y%m%d");
    let minute = format!("{day}{}", strftime_local(t, "/%Y%m%d-%H%M"));
    let second = format!("{minute}{}", strftime_local(t, "/%Y%m%d-%H%M%S"));
    EntryPaths { day, minute, second }
}

/// Writes the index line of an entry into `index`.
fn write_index(transaction: &Transaction<'_>, index: &SharedFile, file_name: &str, log: &[u8]) -> Result<(), String> {
    let log_md5 = md5_hex(log);

    let msg = format::native_index_line(transaction, file_name, log.len(), &log_md5);
    index.write(&msg)
}

pub(super) fn open(audit: &AuditLog) -> Result<Writer, String> {
    let index = audit.log2.as_ref().or(audit.log.as_ref());
    let index = index.map(|path| SharedFile::open(path)).transpose()?;

    if let Some(dir) = &audit.storage_dir {
        create_dir(dir, audit.directory_permission())?;
    }

    Ok(Writer::Parallel { index })
}

/// Saves the entry, and its index line into `index`.
pub(super) fn write(
    index: Option<&SharedFile>,
    audit: &AuditLog,
    transaction: &Transaction<'_>,
    parts: Parts,
) -> Result<(), String> {
    let Some(storage_dir) = &audit.storage_dir else {
        return Err("Log path is not valid.".to_string());
    };

    let paths = entry_paths(transaction.time_stamp);
    let file_name = format!("{}{}-{}", storage_dir, paths.second, transaction.id_in_file_name());
    let log = format::entry(audit, transaction, parts);

    let dir_mode = audit.directory_permission();
    create_dir(&format!("{}{}", storage_dir, paths.day), dir_mode)?;
    create_dir(&format!("{}{}", storage_dir, paths.minute), dir_mode)?;

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    options.mode(audit.file_permission());
    let mut file =
        options.open(&file_name).map_err(|e| format!("Not able to open: {}. {}", file_name, io_reason(&e)))?;
    // No index line for an entry that is not in its file.
    file.write_all(&log).map_err(|e| format!("Not able to write: {}. {}", file_name, io_reason(&e)))?;
    drop(file);

    if let Some(index) = index {
        write_index(transaction, index, &file_name, &log)?;
    }

    Ok(())
}
