//! A node's state on disk, in its data directory:
//!
//! - `snapshot-<seq>.bin`: a stable checkpoint (the book image and the replica state the
//!   checkpoint carries, with its 2f+1 votes), written whole to a temporary file, synced, then
//!   renamed. The two newest are kept.
//! - `safety.log`: what the replica must not forget across a crash (its view, the header it
//!   signed per uncommitted slot, its locked batch), appended and synced (one `fdatasync`)
//!   before any vote leaves. The newest whole record is the state. The file starts with
//!   `ff-safety-log/v1`, then records `len(4) ‖ payload ‖ sha256(len ‖ payload)`. The first
//!   write after the store opens, and any write once the file passes [`SAFETY_LOG_MAX`],
//!   rewrites it to hold one record (temporary file, sync, rename, directory sync), which
//!   also drops a torn tail. A `safety.bin` from an older node (one state and its sha256) is
//!   read when there is no log, and removed once the log replaces it.
//! - `node.log`: the committed batches after the newest snapshot, and the votes of stable
//!   checkpoints since, appended as they happen. Each time a snapshot is written the log is
//!   rewritten to start after it, so the log stays short.
//!
//! The log starts with a header (`ff-node-log/v2`, the genesis state root, the replica id, the
//! sequence number its first batch follows). Then records, each
//! `tag(1) ‖ len(4) ‖ payload ‖ sha256(tag ‖ len ‖ payload)`:
//! - tag 1: one committed batch, as a [`crate::codec`] sync response holding that batch;
//! - tag 2: one checkpoint vote of a stable checkpoint, as a codec checkpoint message.
//!
//! On restart the node installs the newest snapshot that checks out (its own hash, its 2f+1
//! votes, the book's state root), then replays the log after it through its replica, which
//! checks every commit certificate and re-executes every batch. Nothing on disk is trusted
//! because it is on disk.
//!
//! A log record cut short at the end of the file (a crash during a write) is dropped and the
//! file truncated there; the node fetches those batches from its peers. A record whose hash
//! does not match anywhere else is corruption: the node refuses to start.

use crate::codec;
use ff_replica::replica::Checkpoint;
use ff_replica::{BatchBody, BatchHeader, CheckpointVote, Msg, Qc};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 14] = b"ff-node-log/v2";
const HEADER_LEN: u64 = 14 + 32 + 4 + 8;
const SNAP_MAGIC: &[u8; 15] = b"ff-node-snap/v1";
const TAG_BATCH: u8 = 1;
const TAG_CHECKPOINT: u8 = 2;
/// The last stored batch again, under the header a peer certified for it: the same batch
/// committed in a later view (see `Replica::reconcile_last`). It takes the place of the record
/// before it.
const TAG_ADOPT: u8 = 3;
/// Snapshots kept on disk.
pub const SNAPSHOTS_KEPT: usize = 2;
const SAFETY_MAGIC: &[u8; 16] = b"ff-safety-log/v1";
/// Size past which the next safety write rewrites the log to one record.
pub const SAFETY_LOG_MAX: u64 = 4 << 20;

pub type Batch = (BatchHeader, BatchBody, Qc);

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    /// The file belongs to another genesis book or another replica.
    WrongNode,
    /// A record in the middle of the log does not match its hash, or does not decode.
    Corrupt {
        offset: u64,
    },
    /// Batches are not consecutive.
    OutOfOrder {
        offset: u64,
    },
    /// A stored batch did not replay: its certificate or its re-execution did not check out.
    Replay {
        seq: u64,
    },
    /// The log starts after every snapshot that checks out: the batches between are missing.
    Gap {
        snapshot: u64,
        log_base: u64,
    },
    /// A snapshot did not install (its votes, or its book against the state root).
    Snapshot {
        seq: u64,
    },
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// What the store holds, handed to the replica in order on restart: at most one snapshot,
/// first, then the log after it.
pub enum Record {
    Snapshot(Box<Checkpoint>),
    Batch(Box<Batch>),
    Checkpoint(CheckpointVote),
    /// The last batch replayed, under the header its peers committed it with.
    Adopt(Box<Batch>),
}

pub struct Store {
    dir: PathBuf,
    path: PathBuf,
    file: File,
    genesis_root: [u8; 32],
    id: u32,
    /// The log's first batch follows this one (the snapshot it was rewritten after).
    base: u64,
    /// File offset of each stored batch's record, for batches base+1, base+2, ...
    index: Vec<u64>,
    /// Highest checkpoint whose certificate is stored (in the log or a snapshot).
    pub checkpoint_seq: u64,
    /// Batch the newest snapshot on disk is at (0: none).
    pub snapshot_seq: u64,
    pub fsync: bool,
    /// Batches between snapshots (the node sets it from its configuration).
    pub snapshot_every: u64,
    /// A torn record was dropped from the end of the log when it was opened.
    pub truncated_tail: bool,
    /// A snapshot being written off the event loop: its batch and the thread writing it.
    job: Option<(u64, std::thread::JoinHandle<std::io::Result<()>>)>,
    /// The safety log, open for appending, and its length; `None` until the first write.
    safety: Option<(File, u64)>,
    /// Safety writes that rewrote the log whole (the rest were one append and one sync).
    pub safety_rewrites: u64,
    /// Adopted headers stored since the snapshot the log replays from (and since opening).
    pub adoptions: u64,
}

impl Drop for Store {
    /// Waits for a snapshot being written, so nothing touches the directory once the store is
    /// gone (a stopped node's directory can be removed).
    fn drop(&mut self) {
        if let Some((_, h)) = self.job.take() {
            let _ = h.join();
        }
    }
}

fn digest(tag: u8, payload: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([tag])
        .chain_update((payload.len() as u32).to_be_bytes())
        .chain_update(payload)
        .finalize()
        .into()
}

fn header(genesis_root: [u8; 32], id: u32, base: u64) -> Vec<u8> {
    let mut h = MAGIC.to_vec();
    h.extend(genesis_root);
    h.extend(id.to_be_bytes());
    h.extend(base.to_be_bytes());
    h
}

fn record(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(payload.len() + 37);
    rec.push(tag);
    rec.extend((payload.len() as u32).to_be_bytes());
    rec.extend_from_slice(payload);
    rec.extend(digest(tag, payload));
    rec
}

/// Writes the snapshot file for `c` (temporary file, fsync, rename, directory fsync).
fn write_snapshot_file(
    dir: &Path,
    genesis_root: [u8; 32],
    id: u32,
    c: &Checkpoint,
) -> std::io::Result<()> {
    let seq = c.batch_seq;
    let mut body = SNAP_MAGIC.to_vec();
    body.extend(genesis_root);
    body.extend(id.to_be_bytes());
    body.extend(c.encode());
    let sum = Sha256::digest(&body);
    body.extend(sum);
    let tmp = dir.join(format!("{}.tmp", snapshot_name(seq)));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, dir.join(snapshot_name(seq)))?;
    sync_dir(dir);
    Ok(())
}

fn safety_record(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    let n =
        u32::try_from(bytes.len()).map_err(|_| std::io::Error::other("safety state over 4 GiB"))?;
    let mut rec = Vec::with_capacity(4 + bytes.len() + 32);
    rec.extend_from_slice(&n.to_be_bytes());
    rec.extend_from_slice(bytes);
    let sum = Sha256::digest(&rec);
    rec.extend_from_slice(&sum);
    Ok(rec)
}

/// The newest whole record of a safety log (see [`Store::read_safety`]).
fn read_safety_log(b: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
    if b.len() < SAFETY_MAGIC.len() || &b[..SAFETY_MAGIC.len()] != SAFETY_MAGIC {
        return Err(StoreError::Corrupt { offset: 0 });
    }
    let mut at = SAFETY_MAGIC.len();
    let mut last = None;
    while at < b.len() {
        match safety_record_at(b, at) {
            Some(Ok(payload)) => {
                at += 4 + payload.len() + 32;
                last = Some(payload.to_vec());
            }
            Some(Err(end)) => {
                // A record that fails its hash with a good record after it is damage. With
                // none after it, it is the write a crash interrupted (each append is synced
                // before the next, so only the last can be torn).
                if matches!(safety_record_at(b, end), Some(Ok(_))) {
                    return Err(StoreError::Corrupt { offset: at as u64 });
                }
                break;
            }
            // Cut short at the end of the file: a write the crash interrupted.
            None => break,
        }
    }
    Ok(last)
}

/// The safety record at `at`: its payload, `Err(end)` (whole, but its hash does not match),
/// or `None` (it runs past the end of the file).
fn safety_record_at(b: &[u8], at: usize) -> Option<Result<&[u8], usize>> {
    let rest = b.get(at..)?;
    let n = u32::from_be_bytes(rest.get(..4)?.try_into().expect("4 bytes")) as usize;
    let end = 4usize.checked_add(n)?.checked_add(32)?;
    let rec = rest.get(..end)?;
    let (body, sum) = rec.split_at(4 + n);
    Some(if Sha256::digest(body).as_slice() == sum {
        Ok(&body[4..])
    } else {
        Err(at + end)
    })
}

fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

fn snapshot_name(seq: u64) -> String {
    format!("snapshot-{seq:020}.bin")
}

/// Snapshot files in `dir`, newest first.
fn snapshot_files(dir: &Path) -> std::io::Result<Vec<(u64, PathBuf)>> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().to_string();
        if let Some(seq) = name
            .strip_prefix("snapshot-")
            .and_then(|s| s.strip_suffix(".bin"))
            .and_then(|s| s.parse::<u64>().ok())
        {
            v.push((seq, e.path()));
        }
    }
    v.sort_by_key(|x| std::cmp::Reverse(x.0));
    Ok(v)
}

/// Reads a snapshot file; `None` if it is not whole, not this node's, or does not decode.
fn read_snapshot(path: &Path, genesis_root: [u8; 32], id: u32) -> Option<Checkpoint> {
    let b = std::fs::read(path).ok()?;
    let head = SNAP_MAGIC.len() + 32 + 4;
    if b.len() < head + 32 || &b[..SNAP_MAGIC.len()] != SNAP_MAGIC {
        return None;
    }
    let (body, sum) = b.split_at(b.len() - 32);
    if Sha256::digest(body).as_slice() != sum
        || body[SNAP_MAGIC.len()..SNAP_MAGIC.len() + 32] != genesis_root
        || body[SNAP_MAGIC.len() + 32..head] != id.to_be_bytes()
    {
        return None;
    }
    Checkpoint::decode(&body[head..]).ok()
}

impl Store {
    /// Opens (or creates) the store in `dir`, handing what it holds to `replay` in order: the
    /// newest snapshot that checks out, then each log record after it. Records stream from the
    /// file; the whole log is never in memory at once. `replay` returns an error to refuse a
    /// record (a snapshot that will not install, a batch that will not replay).
    pub fn open(
        dir: &Path,
        genesis_root: [u8; 32],
        id: u32,
        mut replay: impl FnMut(Record) -> Result<(), StoreError>,
    ) -> Result<Self, StoreError> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("node.log");
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(&path)?;
        let len = file.metadata()?.len();
        if len == 0 {
            file.write_all(&header(genesis_root, id, 0))?;
            file.sync_all()?;
            sync_dir(dir);
        }
        let len = file.metadata()?.len();
        file.seek(SeekFrom::Start(0))?;
        let mut r = std::io::BufReader::with_capacity(1 << 20, &file);
        let mut got = vec![0u8; HEADER_LEN as usize];
        if r.read_exact(&mut got).is_err()
            || got[..HEADER_LEN as usize - 8]
                != header(genesis_root, id, 0)[..HEADER_LEN as usize - 8]
        {
            return Err(StoreError::WrongNode);
        }
        let base = u64::from_be_bytes(got[HEADER_LEN as usize - 8..].try_into().expect("8 bytes"));

        // The newest snapshot that is whole and this node's. A snapshot that is whole but does
        // not install (votes, root) is refused outright: that is not a crash, it is tampering.
        let mut snapshot_seq = 0;
        for (seq, p) in snapshot_files(dir)? {
            if let Some(c) = read_snapshot(&p, genesis_root, id) {
                if c.batch_seq != seq {
                    return Err(StoreError::Snapshot { seq });
                }
                replay(Record::Snapshot(Box::new(c))).map_err(|_| StoreError::Snapshot { seq })?;
                snapshot_seq = seq;
                break;
            }
        }
        if base > snapshot_seq {
            return Err(StoreError::Gap {
                snapshot: snapshot_seq,
                log_base: base,
            });
        }

        let mut index = Vec::new();
        let mut checkpoint_seq = snapshot_seq;
        let mut at = HEADER_LEN;
        let mut truncated_tail = false;
        let mut adoptions = 0;
        let mut payload = Vec::new();
        while at < len {
            let mut head = [0u8; 5];
            if r.read_exact(&mut head).is_err() {
                truncated_tail = true;
                break;
            }
            let tag = head[0];
            let n = u32::from_be_bytes(head[1..5].try_into().expect("4 bytes")) as usize;
            if n > codec::MAX_FRAME {
                return Err(StoreError::Corrupt { offset: at });
            }
            payload.resize(n, 0);
            let mut sum = [0u8; 32];
            if r.read_exact(&mut payload).is_err() || r.read_exact(&mut sum).is_err() {
                truncated_tail = true;
                break;
            }
            if sum != digest(tag, &payload) {
                return Err(StoreError::Corrupt { offset: at });
            }
            match (tag, codec::decode(&payload)) {
                (TAG_BATCH, Ok(Msg::SyncResponse { mut batches })) if batches.len() == 1 => {
                    let b = batches.pop().expect("one batch");
                    if b.0.batch_seq != base + index.len() as u64 + 1 {
                        return Err(StoreError::OutOfOrder { offset: at });
                    }
                    index.push(at);
                    if b.0.batch_seq > snapshot_seq {
                        replay(Record::Batch(Box::new(b)))?;
                    }
                }
                (TAG_ADOPT, Ok(Msg::SyncResponse { mut batches })) if batches.len() == 1 => {
                    let b = batches.pop().expect("one batch");
                    let last = base + index.len() as u64;
                    if index.is_empty() || b.0.batch_seq != last {
                        return Err(StoreError::OutOfOrder { offset: at });
                    }
                    *index.last_mut().expect("not empty") = at;
                    if b.0.batch_seq > snapshot_seq {
                        adoptions += 1;
                        replay(Record::Adopt(Box::new(b)))?;
                    }
                }
                (TAG_CHECKPOINT, Ok(Msg::Checkpoint(v))) => {
                    if v.batch_seq > snapshot_seq {
                        checkpoint_seq = checkpoint_seq.max(v.batch_seq);
                        replay(Record::Checkpoint(v))?;
                    }
                }
                _ => return Err(StoreError::Corrupt { offset: at }),
            }
            at += 5 + n as u64 + 32;
        }
        drop(r);
        if truncated_tail {
            file.set_len(at)?;
            file.sync_all()?;
        }
        let mut s = Self {
            dir: dir.to_path_buf(),
            path,
            file,
            genesis_root,
            id,
            base,
            index,
            checkpoint_seq,
            snapshot_seq,
            fsync: true,
            snapshot_every: 1_000,
            truncated_tail,
            job: None,
            safety: None,
            safety_rewrites: 0,
            adoptions,
        };
        // A crash between writing a snapshot and rewriting the log can leave a log that ends
        // before the snapshot: start the log after the snapshot.
        if s.snapshot_seq > s.base + s.index.len() as u64 {
            let seq = s.snapshot_seq;
            s.compact_log(seq)?;
        }
        Ok(s)
    }

    /// Batches on disk end here (in the log, or covered by the newest snapshot).
    pub fn stored_seq(&self) -> u64 {
        (self.base + self.index.len() as u64).max(self.snapshot_seq)
    }

    /// The log's first batch follows this one.
    pub fn log_base(&self) -> u64 {
        self.base
    }

    /// Appends the next committed batch (`stored_seq() + 1`).
    pub fn append_batch(&mut self, b: &Batch) -> std::io::Result<()> {
        assert_eq!(b.0.batch_seq, self.stored_seq() + 1, "batches in order");
        assert_eq!(
            self.stored_seq(),
            self.base + self.index.len() as u64,
            "log continues"
        );
        let payload = codec::encode(&Msg::SyncResponse {
            batches: vec![b.clone()],
        });
        let at = self.file.metadata()?.len();
        self.file.write_all(&record(TAG_BATCH, &payload))?;
        self.index.push(at);
        Ok(())
    }

    /// Stores the last stored batch again under the header a peer certified for it; reads and
    /// replays of that batch then return this copy.
    pub fn append_adopt(&mut self, b: &Batch) -> std::io::Result<()> {
        let last = self.base + self.index.len() as u64;
        if self.index.is_empty() || b.0.batch_seq != last {
            return Err(std::io::Error::other(format!(
                "adopted batch {} is not the last in the log ({last})",
                b.0.batch_seq
            )));
        }
        let payload = codec::encode(&Msg::SyncResponse {
            batches: vec![b.clone()],
        });
        let at = self.file.metadata()?.len();
        self.file.write_all(&record(TAG_ADOPT, &payload))?;
        *self.index.last_mut().expect("not empty") = at;
        self.adoptions += 1;
        Ok(())
    }

    /// Appends the votes of a stable checkpoint.
    pub fn append_checkpoint(&mut self, votes: &[CheckpointVote]) -> std::io::Result<()> {
        for v in votes {
            let p = codec::encode(&Msg::Checkpoint(v.clone()));
            self.file.write_all(&record(TAG_CHECKPOINT, &p))?;
            self.checkpoint_seq = self.checkpoint_seq.max(v.batch_seq);
        }
        Ok(())
    }

    /// Makes everything appended so far durable (when `fsync` is on).
    pub fn sync(&mut self) -> std::io::Result<()> {
        if self.fsync {
            self.file.sync_data()?;
        }
        Ok(())
    }

    /// Writes `c` as the newest snapshot, then rewrites the log to hold only the batches after
    /// it, and drops all but the newest [`SNAPSHOTS_KEPT`] snapshots. Each step is durable
    /// before the next: a crash anywhere leaves a snapshot and a log that start where the
    /// other ends, or overlap. Waits for a snapshot being written in the background first.
    pub fn write_snapshot(&mut self, c: &Checkpoint) -> std::io::Result<()> {
        self.poll_snapshot(true)?;
        write_snapshot_file(&self.dir, self.genesis_root, self.id, c)?;
        self.snapshot_written(c.batch_seq)
    }

    /// Starts writing `c` as the newest snapshot on its own thread: encoding the book and the
    /// file write and fsyncs, which grow with the book, stay off the event loop.
    /// [`Store::poll_snapshot`] finishes it (log rewrite and pruning). One at a time.
    pub fn start_snapshot(&mut self, c: &Checkpoint) {
        if self.job.is_some() {
            return;
        }
        let (dir, genesis, id, c) = (self.dir.clone(), self.genesis_root, self.id, c.clone());
        let seq = c.batch_seq;
        let h = std::thread::spawn(move || write_snapshot_file(&dir, genesis, id, &c));
        self.job = Some((seq, h));
    }

    /// Whether a snapshot is being written in the background.
    pub fn snapshot_in_flight(&self) -> bool {
        self.job.is_some()
    }

    /// Finishes a background snapshot once its file is durable (or waits for it, with
    /// `block`): rewrites the log after it and prunes old snapshots. Returns whether one
    /// finished. An error writing it is returned here.
    pub fn poll_snapshot(&mut self, block: bool) -> std::io::Result<bool> {
        let done = self
            .job
            .as_ref()
            .is_some_and(|(_, h)| block || h.is_finished());
        if !done {
            return Ok(false);
        }
        let (seq, h) = self.job.take().expect("checked");
        h.join()
            .map_err(|_| std::io::Error::other("snapshot writer panicked"))??;
        self.snapshot_written(seq)?;
        Ok(true)
    }

    /// Batches the log's in-memory offset index covers.
    pub fn index_len(&self) -> usize {
        self.index.len()
    }

    /// The snapshot at `seq` is durable: start the log after it and drop older snapshots.
    fn snapshot_written(&mut self, seq: u64) -> std::io::Result<()> {
        self.snapshot_seq = seq;
        self.checkpoint_seq = self.checkpoint_seq.max(seq);
        self.compact_log(seq)?;
        for (_, p) in snapshot_files(&self.dir)?.into_iter().skip(SNAPSHOTS_KEPT) {
            let _ = std::fs::remove_file(p);
        }
        Ok(())
    }

    /// Rewrites the log to start after batch `seq` (the newest snapshot), keeping the batches
    /// after it.
    fn compact_log(&mut self, seq: u64) -> std::io::Result<()> {
        let keep = if self.base + (self.index.len() as u64) > seq {
            self.read_batches(seq + 1, u64::MAX, usize::MAX)
                .map_err(|e| std::io::Error::other(format!("{e:?}")))?
        } else {
            Vec::new()
        };
        let tmp = self.dir.join("node.log.tmp");
        let mut index = Vec::with_capacity(keep.len());
        {
            let mut f = File::create(&tmp)?;
            let mut at = HEADER_LEN;
            f.write_all(&header(self.genesis_root, self.id, seq))?;
            for b in &keep {
                let rec = record(
                    TAG_BATCH,
                    &codec::encode(&Msg::SyncResponse {
                        batches: vec![b.clone()],
                    }),
                );
                f.write_all(&rec)?;
                index.push(at);
                at += rec.len() as u64;
            }
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)?;
        sync_dir(&self.dir);
        self.file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&self.path)?;
        self.base = seq;
        self.index = index;

        Ok(())
    }

    /// Records the replica's safety state: one record appended to `safety.log` and synced, or
    /// the log rewritten to hold only this record (see the module notes). Called before any
    /// vote the state records leaves the node.
    pub fn write_safety(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let rec = safety_record(bytes)?;
        match self.safety.as_mut() {
            Some((f, len)) if *len + rec.len() as u64 <= SAFETY_LOG_MAX => {
                f.write_all(&rec)?;
                *len += rec.len() as u64;
                if self.fsync {
                    f.sync_data()?;
                }
            }
            _ => {
                // Drop the handle first: a failed rewrite leaves no stale handle behind.
                self.safety = None;
                let tmp = self.dir.join("safety.log.tmp");
                {
                    let mut f = File::create(&tmp)?;
                    f.write_all(SAFETY_MAGIC)?;
                    f.write_all(&rec)?;
                    if self.fsync {
                        f.sync_all()?;
                    }
                }
                let path = self.dir.join("safety.log");
                std::fs::rename(&tmp, &path)?;
                if self.fsync {
                    sync_dir(&self.dir);
                }
                // The log now holds the state; an older node's file is no longer read.
                match std::fs::remove_file(self.dir.join("safety.bin")) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
                    _ => {}
                }
                let f = OpenOptions::new().append(true).open(&path)?;
                self.safety = Some((f, (SAFETY_MAGIC.len() + rec.len()) as u64));
                self.safety_rewrites += 1;
            }
        }
        Ok(())
    }

    /// The safety state last written, if any: the newest whole record of `safety.log`, or an
    /// older node's `safety.bin` when there is no log. A record cut short at the end of the
    /// log (a crash during the write, before the vote it records left) is passed over. A
    /// record that does not match its hash anywhere else, a log with a bad header or a
    /// `safety.bin` that does not match its hash is damage, and refused.
    pub fn read_safety(&self) -> Result<Option<Vec<u8>>, StoreError> {
        match std::fs::read(self.dir.join("safety.log")) {
            Ok(b) => return read_safety_log(&b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let b = match std::fs::read(self.dir.join("safety.bin")) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if b.len() < 32 {
            return Err(StoreError::Corrupt { offset: 0 });
        }
        let (body, sum) = b.split_at(b.len() - 32);
        if Sha256::digest(body).as_slice() != sum {
            return Err(StoreError::Corrupt { offset: 0 });
        }
        Ok(Some(body.to_vec()))
    }

    /// Stored batches `from..=to` still in the log (at most `max`), read back from the file.
    pub fn read_batches(&self, from: u64, to: u64, max: usize) -> Result<Vec<Batch>, StoreError> {
        let mut f = File::open(&self.path)?;
        let mut out = Vec::new();
        let mut seq = from.max(self.base + 1);
        let last = self.base + self.index.len() as u64;
        while seq <= to.min(last) && out.len() < max {
            let at = self.index[(seq - self.base - 1) as usize];
            f.seek(SeekFrom::Start(at))?;
            let mut head = [0u8; 5];
            f.read_exact(&mut head)?;
            let n = u32::from_be_bytes(head[1..5].try_into().expect("4 bytes")) as usize;
            let mut payload = vec![0; n];
            f.read_exact(&mut payload)?;
            match codec::decode(&payload) {
                Ok(Msg::SyncResponse { mut batches }) if batches.len() == 1 => {
                    out.push(batches.pop().expect("one batch"))
                }
                _ => return Err(StoreError::Corrupt { offset: at }),
            }
            seq += 1;
        }
        Ok(out)
    }
}
