// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! Room on the disk for the store.
//!
//! RocksDB that meets a full disk refuses every later write and may not open
//! again. A write the disk may not hold is refused before RocksDB sees it.

use anyhow::{ensure, Context, Result};
use rocksdb::Options;
use std::{
    fs,
    io::ErrorKind,
    os::{
        fd::AsRawFd,
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

/// Bytes of keys and values up to which a staged write is a control write.
/// The staged records of consensus (1 KiB at most) are below it, data chunks
/// (64 KiB) are above it.
pub const SMALL_WRITE_BYTES: u64 = 4 * 1024;

/// One write buffer of a node, the size RocksDB uses by default.
const WRITE_BUFFER_BYTES: u64 = 64 * 1024 * 1024;
// What RocksDB may hold or write at once, in write buffers. `configure` tells
// RocksDB the same limits.
/// Values of all tables that are only in memory and in the log.
const MEMORY_BUFFERS: u64 = 2;
/// The log, which the next opening may write out as tables.
const LOG_BUFFERS: u64 = 4;
/// A new log file, for which RocksDB takes 1.1 buffers in advance.
const NEW_LOG_BUFFERS: u64 = 2;
/// First-level tables, and the first-level files that start a compaction.
const LEVEL_BASE_BUFFERS: u64 = 4;
const LEVEL_ZERO_FILES: u64 = 4;
/// One compaction, which writes its result before it deletes its inputs.
const COMPACTION_BUFFERS: u64 = LEVEL_ZERO_FILES + LEVEL_BASE_BUFFERS;
/// One flush and one compaction at a time.
const BACKGROUND_JOBS: i32 = 2;
/// RocksDB's messages: so many files that together are one buffer.
const MESSAGE_FILES: u64 = 4;
/// Below this every write is refused.
const CONTROL_MARK_BUFFERS: u64 = MEMORY_BUFFERS + NEW_LOG_BUFFERS + COMPACTION_BUFFERS;
/// Left to control writes and deletions alone.
const CONTROL_HEADROOM_BUFFERS: u64 = 8;
/// Below this bulk writes are refused.
const BULK_MARK_BUFFERS: u64 = CONTROL_MARK_BUFFERS + CONTROL_HEADROOM_BUFFERS;
/// Given up for an opening: writes out the log and leaves the control mark.
const RESERVE_BUFFERS: u64 = LOG_BUFFERS + CONTROL_MARK_BUFFERS;
const RESERVE_FILE: &str = "space-reserve";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Write {
    Bulk,
    /// Durable or small writes, and deletions.
    Control,
}

impl Write {
    pub fn staged(bytes: u64) -> Self {
        if bytes <= SMALL_WRITE_BYTES {
            Self::Control
        } else {
            Self::Bulk
        }
    }
}

/// The marks and the reserve for one size of write buffer.
#[derive(Clone, Copy, Debug)]
pub struct Needs {
    buffer: u64,
}

impl Needs {
    pub const NODE: Self = Self::with_buffer(WRITE_BUFFER_BYTES);

    pub const fn with_buffer(buffer: u64) -> Self {
        Self { buffer }
    }
    pub const fn control_mark(self) -> u64 {
        CONTROL_MARK_BUFFERS * self.buffer
    }
    pub const fn bulk_mark(self) -> u64 {
        BULK_MARK_BUFFERS * self.buffer
    }
    pub const fn reserve(self) -> u64 {
        RESERVE_BUFFERS * self.buffer
    }
    /// Free bytes that `write` needs beside its own. Bulk values leave room
    /// for a reserve that is not held.
    const fn mark(self, write: Write, reserve_held: bool) -> u64 {
        match write {
            Write::Control => self.control_mark(),
            Write::Bulk if reserve_held => self.bulk_mark(),
            Write::Bulk => self.bulk_mark() + self.reserve(),
        }
    }
    const fn admits(self, free: u64, reserve_held: bool, write: Write, bytes: u64) -> bool {
        match self.mark(write, reserve_held).checked_add(bytes) {
            Some(required) => free >= required,
            None => false,
        }
    }
    const fn opens_without_reserve(self, free: u64) -> bool {
        free >= self.reserve()
    }

    pub fn configure(self, options: &mut Options) {
        options.set_db_write_buffer_size((MEMORY_BUFFERS * self.buffer) as usize);
        options.set_max_total_wal_size(LOG_BUFFERS * self.buffer);
        options.set_max_background_jobs(BACKGROUND_JOBS);
        options.set_max_manifest_file_size(self.buffer as usize);
        options.set_keep_log_file_num(MESSAGE_FILES as usize);
        options.set_max_log_file_size((self.buffer / MESSAGE_FILES) as usize);
    }
    pub fn configure_table(self, options: &mut Options) {
        options.set_write_buffer_size(self.buffer as usize);
        options.set_target_file_size_base(self.buffer);
        options.set_level_zero_file_num_compaction_trigger(LEVEL_ZERO_FILES as i32);
        options.set_max_bytes_for_level_base(LEVEL_BASE_BUFFERS * self.buffer);
        options.set_max_compaction_bytes(COMPACTION_BUFFERS * self.buffer);
    }
}

#[derive(Debug)]
pub struct Room {
    // Opening may have to unlink a short or low-space reserve before
    // RocksDB can take its own LOCK. Serialize that earlier decision too.
    _owner: fs::File,
    directory: PathBuf,
    needs: Needs,
    reserve_held: bool,
}

impl Room {
    /// Make room to open the store in `directory`, from the reserve when there
    /// is no other.
    pub fn open(directory: &Path, needs: Needs) -> Result<Self> {
        fs::create_dir_all(directory)?;
        let owner = fs::File::open(directory).context("open store directory")?;
        ensure!(owner.metadata()?.is_dir(), "store path is not a directory");
        owner.try_lock().context("lock store reserve owner")?;
        let mut room = Self {
            _owner: owner,
            directory: directory.to_owned(),
            needs,
            reserve_held: false,
        };
        room.reserve_held = match fs::symlink_metadata(room.reserve_path()) {
            Ok(found) => Self::backed(&found, needs.reserve())?,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(room),
            Err(error) => return Err(error).context("space reserve"),
        };
        if !room.reserve_held || !needs.opens_without_reserve(room.free()?) {
            room.give_up_reserve()?;
        }
        Ok(room)
    }

    // A correct length alone can describe a sparse file. Only a private
    // regular file can return its allocated blocks on the final unlink.
    fn backed(found: &fs::Metadata, bytes: u64) -> Result<bool> {
        ensure!(
            found.is_file() && found.nlink() == 1,
            "space reserve is not a private regular file"
        );
        // Unix st_blocks counts 512-byte units regardless of block size.
        Ok(found.len() == bytes && found.blocks() >= bytes.div_ceil(512))
    }

    pub fn reserve_held(&self) -> bool {
        self.reserve_held
    }

    fn reserve_path(&self) -> PathBuf {
        self.directory.join(RESERVE_FILE)
    }

    fn give_up_reserve(&mut self) -> Result<()> {
        self.reserve_held = false;
        match fs::remove_file(self.reserve_path()) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                Err(error).context("giving up the space reserve")
            }
            _ => Ok(()),
        }
    }

    pub fn free(&self) -> Result<u64> {
        let path = std::ffi::CString::new(self.directory.as_os_str().as_bytes())?;
        let mut found = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: the path ends with a zero and the call fills the structure.
        let found = unsafe {
            ensure!(
                libc::statvfs(path.as_ptr(), found.as_mut_ptr()) == 0,
                "free space of the store: {}",
                std::io::Error::last_os_error()
            );
            found.assume_init()
        };
        found
            .f_bavail
            .checked_mul(found.f_frsize)
            .context("store free byte count overflow")
    }

    /// Whether bulk values are refused at `free` bytes.
    pub fn short(&self, free: u64) -> bool {
        !self.needs.admits(free, self.reserve_held, Write::Bulk, 0)
    }

    /// Take the reserve when it is not held. Call only when not `short`, so
    /// that the bulk mark stays free.
    pub fn take_reserve(&mut self) -> Result<()> {
        if self.reserve_held {
            return Ok(());
        }
        // On a collision neither truncate nor clean up the other file.
        let file =
            fs::File::create_new(self.reserve_path()).context("creating the space reserve")?;
        let taken = (|| -> Result<()> {
            let length =
                libc::off_t::try_from(self.needs.reserve()).map_err(std::io::Error::other)?;
            // SAFETY: the file is open for the whole call.
            if unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, length) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            file.sync_all()?;
            ensure!(
                Self::backed(&file.metadata()?, self.needs.reserve())?,
                "space reserve not fully allocated"
            );
            Ok(())
        })();
        if let Err(error) = taken {
            self.give_up_reserve()?;
            return Err(error).context("taking the space reserve");
        }
        self.reserve_held = true;
        Ok(())
    }

    pub fn admit(&self, free: u64, write: Write, bytes: u64) -> Result<()> {
        ensure!(
            self.needs.admits(free, self.reserve_held, write, bytes),
            "{write:?} write of {bytes} bytes refused: {free} bytes free on the disk of the store"
        );
        Ok(())
    }

    #[cfg(test)]
    pub fn set_needs(&mut self, needs: Needs) {
        self.needs = needs;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marks_refuse_bulk_before_control() {
        let needs = Needs::NODE;
        for bytes in [0, 1, 1024 * 1024] {
            for (write, held, mark) in [
                (Write::Control, true, needs.control_mark()),
                (Write::Control, false, needs.control_mark()),
                (Write::Bulk, true, needs.bulk_mark()),
                (Write::Bulk, false, needs.bulk_mark() + needs.reserve()),
            ] {
                let limit = mark + bytes;
                assert!(!needs.admits(limit - 1, held, write, bytes));
                assert!(needs.admits(limit, held, write, bytes));
                assert!(needs.admits(limit + 1, held, write, bytes));
            }
        }
        assert!(!needs.admits(u64::MAX - 1, true, Write::Control, u64::MAX));
        for write in [Write::Bulk, Write::Control] {
            for held in [false, true] {
                let maximum = u64::MAX - needs.mark(write, held);
                assert!(needs.admits(u64::MAX, held, write, maximum));
                assert!(!needs.admits(u64::MAX, held, write, maximum + 1));
            }
        }
        assert!(needs.control_mark() < needs.bulk_mark());
    }

    #[test]
    fn small_staged_writes_are_control_writes() {
        assert_eq!(Write::staged(SMALL_WRITE_BYTES - 1), Write::Control);
        assert_eq!(Write::staged(SMALL_WRITE_BYTES), Write::Control);
        assert_eq!(Write::staged(SMALL_WRITE_BYTES + 1), Write::Bulk);
    }

    #[test]
    fn reserve_is_given_up_only_when_space_is_short() {
        let needs = Needs::NODE;
        assert!(!needs.opens_without_reserve(needs.reserve() - 1));
        assert!(needs.opens_without_reserve(needs.reserve()));
        assert!(needs.opens_without_reserve(needs.reserve() + 1));

        let directory = tempfile::tempdir().unwrap();
        let small = Needs::with_buffer(64 * 1024);
        let mut room = Room::open(directory.path(), small).unwrap();
        assert!(!room.reserve_held);
        room.take_reserve().unwrap();
        let path = room.reserve_path();
        let original = fs::metadata(&path).unwrap();
        // Different needs would retire the other owner's valid reserve.
        let other_needs = Needs::with_buffer(128 * 1024);
        let error = Room::open(directory.path(), other_needs).unwrap_err();
        assert!(matches!(
            error.downcast_ref::<fs::TryLockError>(),
            Some(fs::TryLockError::WouldBlock)
        ));
        let held = fs::metadata(&path).unwrap();
        assert_eq!((held.dev(), held.ino()), (original.dev(), original.ino()));
        assert!(Room::backed(&held, small.reserve()).unwrap());
        drop(room);
        assert!(Room::open(directory.path(), small).unwrap().reserve_held);
        // A reserve cut short by a crash is not a reserve.
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(small.reserve() - 1)
            .unwrap();
        assert!(!Room::open(directory.path(), small).unwrap().reserve_held);
        assert!(!path.exists());

        fs::File::create_new(&path)
            .unwrap()
            .set_len(small.reserve())
            .unwrap();
        let mut empty = Room::open(directory.path(), small).unwrap();
        assert!(!empty.reserve_held());
        assert!(!path.exists());

        let other = directory.path().join("other");
        fs::write(&other, b"kept").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(empty.take_reserve().is_err());
        drop(empty);
        assert!(Room::open(directory.path(), small).is_err());
        assert!(path.is_symlink());
        fs::remove_file(&path).unwrap();
        let mut empty = Room::open(directory.path(), small).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert!(empty.take_reserve().is_err());
        drop(empty);
        assert!(Room::open(directory.path(), small).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"kept");
        assert_eq!(fs::read(&other).unwrap(), b"kept");
    }
}
