// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! RocksDB-backed encrypted KV store with per-app table isolation.
//!
//! Each "table" maps to a RocksDB column family.  Tables are created
//! on first use and persisted across restarts.  The host stores opaque
//! ciphertext – all encryption/decryption happens inside the enclave.

use super::room::{Needs, Room, Write};
use anyhow::{Context, Result};
use rocksdb::{
    ColumnFamilyDescriptor, Direction, FlushOptions, IteratorMode, Options, WriteBatch,
    WriteOptions, DB,
};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

/// Cap applied to scans when the caller passes `limit == 0`.
const DEFAULT_SCAN_LIMIT: usize = 10_000;

/// Deletions among so many neighbouring entries of a file that make RocksDB
/// compact it.
const DELETION_WINDOW: usize = 128;
const DELETION_TRIGGER: usize = 16;

/// Time between two attempts to bring back space or take the reserve.
const TEND_INTERVAL: Duration = Duration::from_secs(1);

static STORE: OnceLock<Mutex<Store>> = OnceLock::new();

/// Shared options for column families.
fn cf_opts(needs: Needs) -> Options {
    let mut opts = Options::default();
    opts.optimize_for_point_lookup(4); // 4 MiB block-cache per CF
                                       // Values and keys are already encrypted. Compression spends CPU and
                                       // scratch memory on incompressible ciphertext; existing SST files remain
                                       // readable and write/WAL durability semantics are unchanged.
    #[cfg(feature = "stream-read-credit")]
    opts.set_compression_type(rocksdb::DBCompressionType::None);
    opts.add_compact_on_deletion_collector_factory(DELETION_WINDOW, DELETION_TRIGGER, 0.0);
    needs.configure_table(&mut opts);
    opts
}

/// The database and the room it has on its disk.
struct Store {
    db: DB,
    room: Room,
    needs: Needs,
    /// Tables with deletions that may still be only in memory.
    deleted: BTreeSet<String>,
    /// Space was short and deletions since then may still be only in memory.
    reclaiming: bool,
    tended: Option<Instant>,
}

impl Store {
    /// Open or create the store with every table that it has.
    fn open(path: &Path, needs: Needs) -> Result<Self> {
        let room = Room::open(path, needs)?;
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        opts.set_max_open_files(256);
        needs.configure(&mut opts);

        // Discover existing column families (returns at least ["default"]).
        let cfs = DB::list_cf(&opts, path).unwrap_or_else(|_| vec!["default".to_string()]);
        let cf_descriptors = cfs
            .iter()
            .map(|name| ColumnFamilyDescriptor::new(name, cf_opts(needs)));
        let db = DB::open_cf_descriptors(&opts, path, cf_descriptors)
            .with_context(|| format!("Failed to open RocksDB at {}", path.display()))?;
        let mut store = Self {
            db,
            room,
            needs,
            deleted: BTreeSet::new(),
            reclaiming: false,
            tended: None,
        };
        let free = store.room.free()?;
        store.tend(free);
        Ok(store)
    }

    /// Refuse a write that the disk may not hold. RocksDB must not see it.
    fn admit(&mut self, write: Write, bytes: u64) -> Result<()> {
        let free = self.room.free()?;
        self.tend(free);
        self.room.admit(free, write, bytes)
    }

    /// Once space was short, write deletions out so that RocksDB compacts what
    /// they cover. Hold the reserve when space is not short.
    fn tend(&mut self, free: u64) {
        let short = self.room.short(free);
        self.reclaiming |= short;
        if self.tended.is_some_and(|at| at.elapsed() < TEND_INTERVAL) {
            return;
        }
        self.tended = Some(Instant::now());
        if !short {
            if let Err(error) = self.room.take_reserve() {
                log::warn!("KV store: {error:#}");
            }
        }
        if !self.reclaiming {
            return;
        }
        let mut options = FlushOptions::default();
        options.set_wait(false);
        for table in std::mem::take(&mut self.deleted) {
            let Some(cf) = self.db.cf_handle(&table) else {
                continue;
            };
            if let Err(error) = self.db.flush_cf_opt(cf, &options) {
                log::warn!("KV store: writing deletions out: {error}");
                self.deleted.insert(table);
            }
        }
        self.reclaiming = short || !self.deleted.is_empty();
    }

    /// Create the table of an admitted write if necessary.
    fn ensure_table(&mut self, table: &str) -> Result<()> {
        if self.db.cf_handle(table).is_none() {
            self.db
                .create_cf(table, &cf_opts(self.needs))
                .context("KV table creation failed")?;
        }
        Ok(())
    }

    fn put(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<()> {
        self.write_batch(table, &[(key, Some(value))])
    }

    /// Backend-neutral single-record durability. This operation does not interpret
    /// ciphertext, select consensus populations, or prove host rollback resistance.
    fn put_durable(&mut self, table: &str, key: &[u8], value: &[u8]) -> Result<()> {
        anyhow::ensure!(
            enclave_os_common::rpc::durable_kv_put_fields_valid(table.as_bytes(), key, value),
            "invalid durable KV request"
        );
        self.admit(Write::Control, (key.len() + value.len()) as u64)?;
        self.ensure_table(table)?;
        let cf = self.db.cf_handle(table).context("KV table missing")?;
        let mut options = WriteOptions::default();
        options.set_sync(true);
        options.disable_wal(false);
        self.db
            .put_cf_opt(cf, key, value, &options)
            .context("synchronous RocksDB KV write failed")
    }

    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(cf) = self.db.cf_handle(table) else {
            return Ok(None);
        };
        self.db.get_cf(cf, key).context("RocksDB get_cf failed")
    }

    fn delete(&mut self, table: &str, key: &[u8]) -> Result<bool> {
        let existed = self.get(table, key)?.is_some();
        if existed {
            self.write_batch(table, &[(key, None)])?;
        }
        Ok(existed)
    }

    fn write_batch(&mut self, table: &str, ops: &[(&[u8], Option<&[u8]>)]) -> Result<()> {
        let bytes = |values: bool| {
            ops.iter()
                .filter(|(_, value)| value.is_some() || !values)
                .map(|(key, value)| (key.len() + value.map_or(0, <[u8]>::len)) as u64)
                .sum::<u64>()
        };
        self.admit(Write::staged(bytes(true)), bytes(false))?;
        self.ensure_table(table)?;
        let cf = self.db.cf_handle(table).context("KV table missing")?;
        let mut batch = WriteBatch::default();
        for (key, value) in ops {
            match value {
                Some(v) => batch.put_cf(cf, key, v),
                None => batch.delete_cf(cf, key),
            }
        }
        self.db.write(batch).context("RocksDB write batch failed")?;
        if ops.iter().any(|(_, value)| value.is_none()) && !self.deleted.contains(table) {
            self.deleted.insert(table.to_owned());
        }
        Ok(())
    }
}

/// Open (or create) the RocksDB database at `path`.
///
/// All existing column families are opened automatically so that tables
/// created in previous runs survive restarts.
pub fn init(path: &str) -> Result<()> {
    STORE
        .set(Mutex::new(Store::open(Path::new(path), Needs::NODE)?))
        .map_err(|_| anyhow::anyhow!("KV store already initialised"))
}

/// Get a lock on the shared store.
fn store() -> std::sync::MutexGuard<'static, Store> {
    #[cfg(feature = "diagnostic-worker-storage-rpc")]
    let diagnostic = crate::storage_rpc_profile::lock_start();
    let guard = STORE
        .get()
        .expect("KV store not initialised")
        .lock()
        .expect("KV store lock poisoned");
    #[cfg(feature = "diagnostic-worker-storage-rpc")]
    crate::storage_rpc_profile::lock_finish(diagnostic);
    guard
}

/// Store an encrypted key-value pair in the given table.
pub fn put(table: &str, enc_key: &[u8], enc_val: &[u8]) -> Result<()> {
    store().put(table, enc_key, enc_val)
}

/// Store a record that survives a crash once this returns.
pub fn put_durable(table: &str, key: &[u8], value: &[u8]) -> Result<()> {
    store().put_durable(table, key, value)
}

/// Retrieve an encrypted value by encrypted key from the given table.
/// Returns `Ok(None)` if the key is not found.
pub fn get(table: &str, enc_key: &[u8]) -> Result<Option<Vec<u8>>> {
    store().get(table, enc_key)
}

/// Delete an entry by encrypted key from the given table.
/// Returns `Ok(true)` if the key existed.
pub fn delete(table: &str, enc_key: &[u8]) -> Result<bool> {
    store().delete(table, enc_key)
}

/// Apply a batch of operations atomically in the given table.
///
/// Each op is `(key, Some(value))` for a put or `(key, None)` for a
/// delete. RocksDB `WriteBatch` guarantees all-or-nothing.
pub fn write_batch(table: &str, ops: &[(&[u8], Option<&[u8]>)]) -> Result<()> {
    store().write_batch(table, ops)
}

/// Retrieve several encrypted values in one call. Results are in request
/// order; missing keys yield `None`.
pub fn multi_get(table: &str, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>> {
    let store = store();
    let Some(cf) = store.db.cf_handle(table) else {
        return Ok(vec![None; keys.len()]);
    };
    store
        .db
        .multi_get_cf(keys.iter().map(|k| (cf, *k)))
        .into_iter()
        .map(|r| r.context("RocksDB multi_get_cf failed"))
        .collect()
}

/// Range scan `[start, end)` returning key-value pairs in ascending key
/// order. An empty `start` scans from the beginning; an empty `end` is
/// unbounded. `limit == 0` applies [`DEFAULT_SCAN_LIMIT`].
pub fn scan(
    table: &str,
    start: &[u8],
    end: &[u8],
    limit: usize,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let store = store();
    let Some(cf) = store.db.cf_handle(table) else {
        return Ok(Vec::new());
    };
    scan_cf(&store.db, cf, start, end, limit)
}

/// Scan implementation over an already-resolved column family.
fn scan_cf(
    db: &DB,
    cf: &rocksdb::ColumnFamily,
    start: &[u8],
    end: &[u8],
    limit: usize,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let limit = if limit == 0 {
        DEFAULT_SCAN_LIMIT
    } else {
        limit
    };
    let mode = if start.is_empty() {
        IteratorMode::Start
    } else {
        IteratorMode::From(start, Direction::Forward)
    };

    let mut entries = Vec::new();
    for item in db.iterator_cf(&cf, mode) {
        let (k, v) = item.context("RocksDB iterator failed")?;
        if !end.is_empty() && &*k >= end {
            break;
        }
        entries.push((k.to_vec(), v.to_vec()));
        if entries.len() >= limit {
            break;
        }
    }
    Ok(entries)
}

/// List all keys in a table, optionally filtered by a prefix.
///
/// Returns up to `limit` keys whose raw bytes start with `prefix`.
/// Pass an empty prefix to list all keys.
pub fn list_keys(table: &str, prefix: &[u8], limit: usize) -> Result<Vec<Vec<u8>>> {
    let store = store();
    let Some(cf) = store.db.cf_handle(table) else {
        return Ok(Vec::new());
    };

    let iter = store.db.iterator_cf(cf, IteratorMode::Start);
    let mut keys = Vec::new();
    for item in iter {
        let (k, _v) = item.context("RocksDB iterator failed")?;
        if prefix.is_empty() || k.starts_with(prefix) {
            keys.push(k.to_vec());
            if keys.len() >= limit {
                break;
            }
        } else if !prefix.is_empty() && &*k > prefix {
            // Keys are sorted — if we're past the prefix, stop early
            // (only works when prefix bytes form a valid range boundary).
            break;
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const SMALL: Needs = Needs::with_buffer(256 * 1024);
    const DISK: Needs = Needs::with_buffer(1024 * 1024);

    struct TestDbDirectory(PathBuf);

    impl Drop for TestDbDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Helper: open a fresh RocksDB in a temp dir for one test.
    fn open_tmp() -> (TestDbDirectory, DB) {
        static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "honest-mini-rocksdb-test-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        let mut opts = Options::default();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        let db = DB::open_cf(&opts, &path, ["default"]).unwrap();
        (TestDbDirectory(path), db)
    }

    #[test]
    fn put_get_delete_default_cf() {
        check_durable_control_write();
        let (_tmp, db) = open_tmp();

        let key = b"encrypted_key_123";
        let val = b"encrypted_value_456";

        db.put(key, val).unwrap();

        let retrieved = db.get(key).unwrap();
        assert_eq!(retrieved, Some(val.to_vec()));

        db.delete(key).unwrap();

        let after_delete = db.get(key).unwrap();
        assert_eq!(after_delete, None);
    }

    fn check_durable_control_write() {
        let directory = tempfile::tempdir().unwrap();
        let table = "honest.bft-control";
        let key = b"sealed-initialization-v1";
        let value = b"opaque-sealed-ciphertext";
        let mut store = Store::open(directory.path(), SMALL).unwrap();
        store.put_durable(table, key, value).unwrap();
        assert_eq!(store.get(table, key).unwrap(), Some(value.to_vec()));
        assert!(store.put_durable("bad/table", key, value).is_err());
        assert!(store.put_durable("other", b"", value).is_err());
        assert!(store.db.cf_handle("bad/table").is_none());
        assert!(store.db.cf_handle("other").is_none());
        drop(store);
        let store = Store::open(directory.path(), SMALL).unwrap();
        assert_eq!(store.get(table, key).unwrap(), Some(value.to_vec()));
    }

    #[test]
    fn refused_writes_do_not_reach_rocksdb() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = Store::open(directory.path(), SMALL).unwrap();
        let bulk = vec![7; 64 * 1024];
        store.put("kept", b"key", &bulk).unwrap();
        let sequence = store.db.latest_sequence_number();
        store.room.set_needs(Needs::with_buffer(1 << 50));
        assert!(store.put("kept", b"key", b"small").is_err());
        assert!(store.put("new", b"key", &bulk).is_err());
        assert!(store.put_durable("new", b"key", b"small").is_err());
        assert!(store.delete("kept", b"key").is_err());
        assert!(!store.delete("new", b"key").unwrap());
        assert_eq!(store.get("new", b"key").unwrap(), None);
        assert!(store.db.cf_handle("new").is_none());
        assert_eq!(store.db.latest_sequence_number(), sequence);
        assert_eq!(store.get("kept", b"key").unwrap(), Some(bulk));
        store.room.set_needs(SMALL);
        assert!(store.delete("kept", b"key").unwrap());
    }

    /// An otherwise unused file system of 200 MB.
    const SMALL_DISK: &str = "HONEST_SMALL_DISK";
    /// Round and last acknowledged vote, given to the process of one round.
    const SMALL_DISK_ROUND: &str = "HONEST_SMALL_DISK_ROUND";
    const ROUNDS: u32 = 12;
    const VOTES: u32 = 2_000;
    const VALUE_BYTES: usize = 64 * 1024;
    const KEPT: u32 = 64;
    /// Free bytes once every deleted value has given its space back.
    const RECLAIMED: u64 = 110 << 20;
    /// The longest that one refusal, vote or deletion may take.
    const SLOWEST: Duration = Duration::from_secs(5);

    /// Incompressible bytes that depend on the key alone.
    fn value(key: &str, length: usize) -> Vec<u8> {
        let mut state = key.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
        });
        let mut bytes = Vec::with_capacity(length + 8);
        while bytes.len() < length {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            bytes.extend_from_slice(&state.to_le_bytes());
        }
        bytes.truncate(length);
        bytes
    }

    fn timed<T>(work: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let result = work();
        let taken = started.elapsed();
        assert!(taken < SLOWEST, "one call took {taken:?}");
        result
    }

    fn vote(store: &mut Store, number: u32) -> Result<()> {
        timed(|| store.put_durable("control", b"last", &number.to_be_bytes()))?;
        let slot = (number % 50).to_be_bytes();
        timed(|| store.put_durable("control", &slot, &value(&number.to_string(), 4096)))
    }

    fn data_keys(store: &Store) -> Vec<Vec<u8>> {
        store.db.cf_handle("data").map_or_else(Vec::new, |cf| {
            store
                .db
                .iterator_cf(cf, IteratorMode::Start)
                .map(|item| item.unwrap().0.to_vec())
                .collect()
        })
    }

    /// Fill the disk with bulk values until one is refused.
    fn fill(store: &mut Store, label: &str) -> u32 {
        let mut written = 0;
        loop {
            let key = format!("{label}/{written:08}");
            if timed(|| store.put("data", key.as_bytes(), &value(&key, VALUE_BYTES))).is_err() {
                return written;
            }
            written += 1;
        }
    }

    /// Delete `keys` and vote until their space is free again.
    fn reclaim(store: &mut Store, keys: &[Vec<u8>], voted: &mut u32) -> Duration {
        for key in keys {
            assert!(timed(|| store.delete("data", key)).unwrap());
        }
        let started = Instant::now();
        while store.room.free().unwrap() < RECLAIMED {
            assert!(started.elapsed() < Duration::from_secs(60), "no space back");
            *voted += 1;
            vote(store, *voted).unwrap();
            std::thread::sleep(Duration::from_millis(50));
        }
        started.elapsed()
    }

    fn small_disk_round(disk: &Path, round: u32, mut voted: u32) {
        let filler = disk.join("other-program");
        let started = Instant::now();
        let mut store = Store::open(&disk.join("kv"), DISK).unwrap();
        let opened = started.elapsed();
        if round > 0 {
            assert_eq!(
                store.get("control", b"last").unwrap(),
                Some(voted.to_be_bytes().to_vec())
            );
        }
        for number in 0..KEPT {
            let key = format!("{number:08}");
            let expected = value(&key, VALUE_BYTES);
            if round == 0 {
                store.put("kept", key.as_bytes(), &expected).unwrap();
            }
            let found = store.get("kept", key.as_bytes()).unwrap();
            assert_eq!(found, Some(expected));
        }
        let left = data_keys(&store);
        assert!(round == 0 || !left.is_empty());
        let after_restart = reclaim(&mut store, &left, &mut voted);
        let _ = std::fs::remove_file(&filler);

        let first = fill(&mut store, "first");
        assert!(first > 500, "only {first} values fit");
        for number in 0..VOTES {
            voted += 1;
            vote(&mut store, voted).unwrap();
            if number % 100 == 0 {
                let _ = timed(|| store.put("data", b"first/more", &value("more", VALUE_BYTES)));
            }
        }
        let left = data_keys(&store);
        let running = reclaim(&mut store, &left, &mut voted);
        let second = fill(&mut store, "second");
        assert!(second > 500, "only {second} values fit");

        let lowest = store.room.free().unwrap();
        if round % 2 == 1 {
            // Another program takes all that is left.
            let mut file = std::fs::File::create(&filler).unwrap();
            while std::io::Write::write_all(&mut file, &[1; 4096]).is_ok() {}
            assert!(vote(&mut store, voted + 1).is_err());
            assert!(timed(|| store.delete("data", b"second/00000000")).is_err());
            let key = "second/00000001";
            let found = store.get("data", key.as_bytes()).unwrap();
            assert_eq!(found, Some(value(key, VALUE_BYTES)));
        }
        println!(
            "round {round}: opened {opened:?}, space back {after_restart:?} and {running:?}, \
             values {first} and {second}, free {} KiB",
            lowest >> 10
        );
        println!("voted={voted}");
        // SAFETY: ends this process without any cleanup.
        unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
    }

    #[test]
    #[ignore = "needs an empty file system of 200 MB in HONEST_SMALL_DISK"]
    fn store_survives_a_full_disk() {
        use std::os::unix::process::ExitStatusExt;
        let disk = std::env::var(SMALL_DISK).expect(SMALL_DISK);
        if let Ok(round) = std::env::var(SMALL_DISK_ROUND) {
            let (round, voted) = round.split_once(' ').unwrap();
            return small_disk_round(
                Path::new(&disk),
                round.parse().unwrap(),
                voted.parse().unwrap(),
            );
        }
        let mut voted = String::from("0");
        for round in 0..ROUNDS {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["store_survives_a_full_disk", "--ignored", "--nocapture"])
                .env(SMALL_DISK_ROUND, format!("{round} {voted}"))
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout);
            print!("{text}");
            let errors = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.signal(), Some(libc::SIGKILL), "{errors}");
            voted = text
                .lines()
                .find_map(|line| line.strip_prefix("voted="))
                .unwrap()
                .to_owned();
        }
    }

    #[test]
    fn get_missing_returns_none() {
        let (_tmp, db) = open_tmp();
        assert_eq!(db.get(b"no_such_key").unwrap(), None);
    }

    #[test]
    fn overwrite_existing_key() {
        let (_tmp, db) = open_tmp();
        db.put(b"k", b"v1").unwrap();
        db.put(b"k", b"v2").unwrap();
        assert_eq!(db.get(b"k").unwrap(), Some(b"v2".to_vec()));
    }

    #[test]
    fn binary_keys_and_values() {
        let (_tmp, db) = open_tmp();
        let key = (0u8..=255).collect::<Vec<u8>>();
        let val = vec![0xFFu8; 64_000];
        db.put(&key, &val).unwrap();
        assert_eq!(db.get(&key).unwrap().unwrap(), val);
    }

    #[test]
    fn write_batch_atomic_put_and_delete() {
        let (_tmp, db) = open_tmp();
        db.put(b"old", b"v").unwrap();

        let mut batch = WriteBatch::default();
        let cf = db.cf_handle("default").unwrap();
        batch.put_cf(&cf, b"a", b"1");
        batch.put_cf(&cf, b"b", b"2");
        batch.delete_cf(&cf, b"old");
        db.write(batch).unwrap();

        assert_eq!(db.get(b"a").unwrap(), Some(b"1".to_vec()));
        assert_eq!(db.get(b"b").unwrap(), Some(b"2".to_vec()));
        assert_eq!(db.get(b"old").unwrap(), None);
    }

    #[test]
    fn multi_get_preserves_order_and_misses() {
        let (_tmp, db) = open_tmp();
        db.put(b"k1", b"v1").unwrap();
        db.put(b"k3", b"v3").unwrap();

        let cf = db.cf_handle("default").unwrap();
        let keys: Vec<&[u8]> = vec![b"k3", b"k2", b"k1"];
        let results: Vec<Option<Vec<u8>>> = db
            .multi_get_cf(keys.iter().map(|k| (cf, *k)))
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            results,
            vec![Some(b"v3".to_vec()), None, Some(b"v1".to_vec())]
        );
    }

    #[test]
    fn scan_range_semantics() {
        let (_tmp, db) = open_tmp();
        for (k, v) in [(b"a", b"1"), (b"b", b"2"), (b"c", b"3"), (b"d", b"4")] {
            db.put(k, v).unwrap();
        }
        let cf = db.cf_handle("default").unwrap();

        // [b, d) is half-open: includes b and c, excludes d.
        let entries = scan_cf(&db, cf, b"b", b"d", 100).unwrap();
        assert_eq!(
            entries,
            vec![
                (b"b".to_vec(), b"2".to_vec()),
                (b"c".to_vec(), b"3".to_vec())
            ]
        );

        // Empty start scans from the beginning; empty end is unbounded.
        let entries = scan_cf(&db, cf, b"", b"", 100).unwrap();
        assert_eq!(entries.len(), 4);

        // Limit truncates.
        let entries = scan_cf(&db, cf, b"", b"", 3).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[2].0, b"c".to_vec());

        // Start between keys lands on the next key.
        let entries = scan_cf(&db, cf, b"bb", b"", 100).unwrap();
        assert_eq!(entries[0].0, b"c".to_vec());

        // Empty range.
        let entries = scan_cf(&db, cf, b"x", b"", 100).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn column_family_isolation() {
        let (_tmp, mut db) = open_tmp();

        // Create two column families.
        db.create_cf("app:alice", &cf_opts(SMALL)).unwrap();
        db.create_cf("app:bob", &cf_opts(SMALL)).unwrap();

        let cf_a = db.cf_handle("app:alice").unwrap();
        let cf_b = db.cf_handle("app:bob").unwrap();

        db.put_cf(&cf_a, b"key", b"alice_value").unwrap();
        db.put_cf(&cf_b, b"key", b"bob_value").unwrap();

        assert_eq!(
            db.get_cf(&cf_a, b"key").unwrap(),
            Some(b"alice_value".to_vec())
        );
        assert_eq!(
            db.get_cf(&cf_b, b"key").unwrap(),
            Some(b"bob_value".to_vec())
        );

        // Default CF should NOT have "key".
        assert_eq!(db.get(b"key").unwrap(), None);
    }
}
