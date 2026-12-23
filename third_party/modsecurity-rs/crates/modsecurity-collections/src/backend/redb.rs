//! The redb collection backend.
//!
//! Persistent collections (`IP`, `SESSION`, `USER`, `GLOBAL`, `RESOURCE`)
//! stored in a redb file shared by every process using the library:
//! `modsec-shared-collections.redb` in the directory of `SecDataDir`, else
//! in the working directory (see [`crate::use_data_dir`]). The file is opened in redb's multi-writer mode: any number
//! of processes (nginx workers) read and write it, one write transaction
//! at a time. Values are stored as `CollectionData::serialize` (value +
//! expiry), as with LMDB, in one table of byte keys; the collection logic
//! is [`Stored`].
//!
//! The database is opened on first use and kept for the whole process.
#![cfg(feature = "redb")]

use std::path::PathBuf;
use std::sync::OnceLock;

use redb::{
    Builder, ConcurrencyMode, Database, ReadableDatabase, ReadableTable, TableDefinition, TableError, WriteTransaction,
};

use crate::StorageError;
use crate::backend::stored::{Store, Stored, Sweeps, key_after};

/// The name of the shared collections file.
const FILE_NAME: &str = "modsec-shared-collections.redb";

/// The one table: key -> `CollectionData::serialize`.
const TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("collections");

static SHARED: OnceLock<Result<Database, String>> = OnceLock::new();

/// The database of the process, opened on first use at the path `path`
/// makes (later calls get that one, and do not call `path`).
fn shared(path: impl FnOnce() -> PathBuf) -> Result<&'static Database, StorageError> {
    let opened = SHARED.get_or_init(|| {
        let path = path();
        let database = Builder::new().set_concurrency_mode(ConcurrencyMode::MultiWriter).create(&path);
        database.map_err(|e| format!("{}: {e}", path.display()))
    });
    opened.as_ref().map_err(|e| StorageError::new("open", e.clone()))
}

/// A collection stored in the shared redb database.
pub type Redb = Stored<RedbStore>;

/// The shared redb database, as a [`Store`].
#[derive(Default)]
pub struct RedbStore;

fn database() -> Result<&'static Database, StorageError> {
    shared(|| crate::data_file(FILE_NAME))
}

/// Runs `f` in a write transaction and commits it. A failure leaves the
/// database as it was.
fn write(f: impl FnOnce(&WriteTransaction) -> Result<(), StorageError>) -> Result<(), StorageError> {
    let txn = database()?.begin_write().map_err(failed("begin"))?;
    f(&txn)?;
    txn.commit().map_err(failed("commit"))
}

/// The first key after those that start with `prefix` (`None`: there is
/// none, every key from `prefix` on starts with it).
fn prefix_end(prefix: &[u8]) -> Option<Vec<u8>> {
    let last = prefix.iter().rposition(|&b| b != 0xff)?;
    let mut end = prefix[..=last].to_vec();
    end[last] += 1;
    Some(end)
}

/// A failure of redb in `operation`.
fn failed<E: std::fmt::Display>(operation: &'static str) -> impl Fn(E) -> StorageError {
    move |e| StorageError::new(operation, e.to_string())
}

/// Where the sweep of this process is.
static SWEEPS: std::sync::Mutex<Sweeps> = std::sync::Mutex::new(Sweeps::new());

impl Store for RedbStore {
    fn get<T>(&self, key: &[u8], read: impl FnOnce(&[u8]) -> T) -> Result<Option<T>, StorageError> {
        let txn = database()?.begin_read().map_err(failed("begin"))?;
        let table = match txn.open_table(TABLE) {
            Ok(table) => table,
            // Nothing was ever stored.
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(failed("open table")(e)),
        };
        Ok(table.get(key).map_err(failed("get"))?.map(|v| read(v.value())))
    }

    fn replace(&self, key: &[u8], build: impl FnOnce(Option<&[u8]>) -> Vec<u8>) -> Result<(), StorageError> {
        write(|txn| {
            let mut table = txn.open_table(TABLE).map_err(failed("open table"))?;
            let previous = table.get(key).map_err(failed("get"))?.map(|v| v.value().to_vec());
            let data = build(previous.as_deref());
            table.insert(key, data.as_slice()).map_err(failed("put"))?;
            Ok(())
        })
    }

    fn delete(&self, key: &[u8], when: impl FnOnce(&[u8]) -> bool) -> Result<(), StorageError> {
        write(|txn| {
            let mut table = txn.open_table(TABLE).map_err(failed("open table"))?;
            let delete = match table.get(key).map_err(failed("get"))? {
                None => return Ok(()),
                Some(v) => when(v.value()),
            };
            if delete {
                table.remove(key).map_err(failed("del"))?;
            }
            Ok(())
        })
    }

    fn delete_where(&self, prefix: &[u8], mut doomed: impl FnMut(&[u8]) -> bool) -> Result<usize, StorageError> {
        let mut deleted = 0;
        write(|txn| {
            let mut table = txn.open_table(TABLE).map_err(failed("open table"))?;
            let mut keep = |key: &[u8], data: &[u8]| {
                let delete = key.starts_with(prefix) && doomed(data);
                deleted += usize::from(delete);
                !delete
            };
            match prefix_end(prefix) {
                Some(end) => table.retain_in(prefix..end.as_slice(), &mut keep),
                None => table.retain_in(prefix.., &mut keep),
            }
            .map_err(failed("del"))
        })?;
        Ok(deleted)
    }

    fn delete_among(
        &self,
        from: &[u8],
        limit: usize,
        mut doomed: impl FnMut(&[u8]) -> bool,
    ) -> Result<(usize, Option<Vec<u8>>), StorageError> {
        let mut deleted = 0;
        let mut next = None;
        write(|txn| {
            let mut table = txn.open_table(TABLE).map_err(failed("open table"))?;
            // The keys are read first: the range borrows the table.
            let mut looked_at = Vec::new();
            for entry in table.range(from..).map_err(failed("cursor"))?.take(limit) {
                // An entry that cannot be read ends the step, as with LMDB.
                let Ok((key, data)) = entry else { break };
                looked_at.push((key.value().to_vec(), doomed(data.value())));
            }
            next = (looked_at.len() == limit).then(|| key_after(&looked_at[limit - 1].0));
            for (key, _) in looked_at.iter().filter(|(_, doomed)| *doomed) {
                table.remove(key.as_slice()).map_err(failed("del"))?;
                deleted += 1;
            }
            Ok(())
        })?;
        Ok((deleted, next))
    }

    fn sweeps(&self) -> &std::sync::Mutex<Sweeps> {
        &SWEEPS
    }

    fn walk(&self, prefix: &[u8], mut f: impl FnMut(&[u8], &[u8])) -> Result<(), StorageError> {
        let txn = database()?.begin_read().map_err(failed("begin"))?;
        let table = match txn.open_table(TABLE) {
            Ok(table) => table,
            // Nothing was ever stored.
            Err(TableError::TableDoesNotExist(_)) => return Ok(()),
            Err(e) => return Err(failed("open table")(e)),
        };
        for entry in table.range(prefix..).map_err(failed("cursor"))? {
            // An entry that cannot be read ends the walk, as with LMDB.
            let Ok((key, data)) = entry else { break };
            if !key.value().starts_with(prefix) {
                break;
            }
            f(key.value(), data.value());
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The database file of the tests of this process.
    fn temp_path() -> String {
        let dir = std::env::temp_dir().join(format!("msrs-redb-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("modsec-shared-collections.redb").to_str().unwrap().to_string()
    }

    /// Opens the database of the tests of this process (if none is open).
    pub(in crate::backend) fn database_in_temp_dir() {
        shared(|| temp_path().into()).unwrap();
    }

    /// Opens the database of this process at `path` (if none is open).
    pub(in crate::backend) fn open_at(path: &str) {
        shared(|| path.into()).unwrap();
    }

    #[test]
    fn delete_among() {
        database_in_temp_dir();
        crate::backend::stored::tests::check_delete_among(&RedbStore, &format!("da{}-", std::process::id()));
    }

    #[test]
    fn delete_where() {
        database_in_temp_dir();
        crate::backend::stored::tests::check_delete_where(&RedbStore, &format!("dw{}-", std::process::id()));
    }

    /// The keys that start with a prefix end before this one.
    #[test]
    fn the_end_of_a_prefix() {
        assert_eq!(prefix_end(b"ab"), Some(b"ac".to_vec()));
        assert_eq!(prefix_end(b"a\xff\xff"), Some(b"b".to_vec()));
        assert_eq!(prefix_end(b"\xff"), None);
        assert_eq!(prefix_end(b""), None);
    }

    /// The errors of redb are reported with what redb said.
    #[test]
    fn errors_carry_the_message() {
        let error = failed("get")("table is broken");
        assert_eq!(error.to_string(), "get failed (table is broken)");
    }
}
