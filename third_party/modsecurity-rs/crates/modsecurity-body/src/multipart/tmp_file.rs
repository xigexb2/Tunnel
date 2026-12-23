//! The temporary files of uploaded file parts.

use std::fs::File;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use modsecurity_types::{DebugSink, ms_dbg_opt};

/// A temporary file with the content of an uploaded file part.
///
/// The parser makes it and writes it; [`super::Parsed::tmp_files`] hands
/// it to the transaction, which has it until it is done: the file is
/// deleted then ([`TmpFile::delete`], or when the value is dropped) unless
/// it is to be kept (`SecUploadKeepFiles`).
#[derive(Debug)]
pub struct TmpFile {
    path: String,
    /// Open until the content is written.
    file: Option<File>,
    /// Whether the file is still on disk for this value to delete.
    on_disk: bool,
    /// Whether the file stays on disk when the transaction is done. It
    /// does not unless this is asked for, so that a file nobody decided
    /// about (an upload that was cut short) is not left behind.
    keep: bool,
}

impl TmpFile {
    /// Makes the file `<prefix>-file-<six random characters>`, readable and
    /// writable by its owner only, or with the permissions `mode` when it
    /// is not 0 (`SecUploadFileMode`). `Err`: the name of the file that
    /// could not be made, or given its permissions (it is deleted then).
    pub(super) fn create(prefix: &str, mode: u32) -> Result<TmpFile, String> {
        Self::create_with(prefix, |file| set_permissions(file, mode))
    }

    /// [`Self::create`], giving the file its permissions with `chmod`.
    fn create_with(prefix: &str, chmod: impl FnOnce(&File) -> std::io::Result<()>) -> Result<TmpFile, String> {
        let name_at =
            prefix.rfind(|character: char| character == '/' || character == '\\').map_or(0, |separator| separator + 1);
        let (directory, name) = prefix.split_at(name_at);
        let created = tempfile::Builder::new()
            .prefix(&format!("{name}-file-"))
            .rand_bytes(6)
            .tempfile_in(if directory.is_empty() { "." } else { directory })
            // The file outlives this handle: the `TmpFile` decides about it.
            .and_then(|file| file.keep().map_err(|e| e.error));
        let Ok((file, path)) = created else {
            return Err(format!("{prefix}-file-XXXXXX"));
        };
        let path = format!("{directory}{}", path.file_name().unwrap_or_default().to_string_lossy());
        let tmp = TmpFile { path, file: Some(file), on_disk: true, keep: false };
        match tmp.file.as_ref().map(chmod) {
            Some(Ok(())) => Ok(tmp),
            // Dropped here: the file is deleted.
            _ => Err(tmp.path.clone()),
        }
    }

    /// The path of the file.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Writes `content`, all there is of the file, and closes it.
    pub(super) fn store(&mut self, content: &[u8]) -> std::io::Result<()> {
        match self.file.take() {
            Some(mut file) => file.write_all(content),
            None => Err(std::io::ErrorKind::NotFound.into()),
        }
    }

    /// Leaves the file on disk when the transaction is done.
    pub(super) fn keep(&mut self) {
        self.keep = true;
    }

    /// Deletes the file unless it is to be kept, and says so in the debug
    /// log `debug`. (A value that is dropped does the same, without a
    /// debug log to say it in.)
    pub fn delete(&mut self, debug: Option<&dyn DebugSink>) {
        self.file = None;
        if !std::mem::take(&mut self.on_disk) || self.keep {
            return;
        }
        match std::fs::remove_file(&self.path) {
            Err(e) => ms_dbg_opt!(
                debug,
                1,
                "Multipart: Failed to delete file (part) \"{}\": {}",
                self.path,
                modsecurity_codec::errno::io_reason(&e)
            ),
            Ok(()) => ms_dbg_opt!(debug, 4, "Multipart: file deleted successfully (part) \"{}\"", self.path),
        }
    }
}

impl Drop for TmpFile {
    fn drop(&mut self) {
        self.delete(None);
    }
}

#[cfg(unix)]
fn set_permissions(file: &File, mode: u32) -> std::io::Result<()> {
    if mode == 0 { Ok(()) } else { file.set_permissions(std::fs::Permissions::from_mode(mode)) }
}

#[cfg(not(unix))]
fn set_permissions(_file: &File, _mode: u32) -> std::io::Result<()> {
    // Windows 使用创建者 ACL，无法用 POSIX mode 精确表达。tempfile 已按
    // 当前用户创建，保持 ACL 不变比错误地改成全局可读更安全。
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn directory(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("msrs-tmp-file-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The file is `<prefix>-file-` and six random characters, for its
    /// owner only, holds what is stored in it, and is gone when the value
    /// is.
    #[test]
    fn a_file_is_deleted_with_its_value() {
        let dir = directory("deleted");
        let prefix = dir.join("upload").to_str().unwrap().to_string();

        let mut tmp = TmpFile::create(&prefix, 0).unwrap();
        let path = tmp.path().to_string();
        let random = path.strip_prefix(&format!("{prefix}-file-")).expect("the prefix");
        assert!(random.len() == 6 && random.bytes().all(|c| c.is_ascii_alphanumeric()), "{random}");
        #[cfg(unix)]
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        tmp.store(b"data").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"data");
        // The content is written once.
        assert!(tmp.store(b"more").is_err());
        drop(tmp);
        assert!(!Path::new(&path).exists());

        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_file_has_the_mode_asked_for() {
        let dir = directory("mode");
        let tmp = TmpFile::create(dir.join("upload").to_str().unwrap(), 0o640).unwrap();
        #[cfg(unix)]
        assert_eq!(std::fs::metadata(tmp.path()).unwrap().permissions().mode() & 0o777, 0o640);
        drop(tmp);
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_kept_file_stays() {
        let dir = directory("kept");
        let mut tmp = TmpFile::create(dir.join("upload").to_str().unwrap(), 0).unwrap();
        let path = tmp.path().to_string();
        tmp.keep();
        tmp.delete(None);
        drop(tmp);
        assert!(Path::new(&path).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A file that cannot be made, or that was made and cannot be given
    /// its permissions (`SecUploadFileMode`), is an error with its name,
    /// and nothing is left on disk. (A file without its permissions was
    /// left there.)
    #[test]
    fn a_file_that_cannot_be_made_leaves_nothing() {
        let dir = directory("failed");
        let prefix = dir.join("upload").to_str().unwrap().to_string();

        let denied = TmpFile::create_with(&prefix, |_| Err(std::io::ErrorKind::PermissionDenied.into()));
        let path = denied.unwrap_err();
        assert!(path.starts_with(&format!("{prefix}-file-")), "{path}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        let missing = dir.join("missing/upload").to_str().unwrap().to_string();
        assert_eq!(TmpFile::create(&missing, 0).unwrap_err(), format!("{missing}-file-XXXXXX"));

        std::fs::remove_dir(&dir).unwrap();
    }
}
