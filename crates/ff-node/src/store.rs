//! A node's state on disk: its committed batches and the checkpoint certificates it saw, in
//! one append-only file (`node.log` in the data directory).
//!
//! The file starts with a header (`ff-node-log/v1`, the genesis state root, the replica id).
//! Then records, each `tag(1) ‖ len(4) ‖ payload ‖ sha256(tag ‖ len ‖ payload)`:
//! - tag 1: one committed batch, as a [`crate::codec`] sync response holding that batch;
//! - tag 2: one checkpoint vote of a stable checkpoint, as a codec checkpoint message.
//!
//! On restart the node replays the file through its replica, which checks every commit
//! certificate and re-executes every batch, then applies the checkpoint certificates so the
//! replica prunes as it did when live. Nothing on disk is trusted because it is on disk.
//!
//! A record cut short at the end of the file (a crash during a write) is dropped and the file
//! truncated there; the node fetches those batches from its peers. A record whose hash does not
//! match anywhere else is corruption: the node refuses to start.

use crate::codec;
use ff_replica::{BatchBody, BatchHeader, CheckpointVote, Msg, Qc};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 14] = b"ff-node-log/v1";
const HEADER_LEN: u64 = 14 + 32 + 4;
const TAG_BATCH: u8 = 1;
const TAG_CHECKPOINT: u8 = 2;

pub type Batch = (BatchHeader, BatchBody, Qc);

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    /// The file belongs to another genesis book or another replica.
    WrongNode,
    /// A record in the middle of the file does not match its hash, or does not decode.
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
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// One record of the file, handed to the replica in order on restart.
pub enum Record {
    Batch(Box<Batch>),
    Checkpoint(CheckpointVote),
}

pub struct Store {
    path: PathBuf,
    file: File,
    /// File offset of each stored batch's record, by sequence number from 1.
    index: Vec<u64>,
    /// Highest checkpoint whose certificate is stored.
    pub checkpoint_seq: u64,
    pub fsync: bool,
    /// A torn record was dropped from the end of the file when it was opened.
    pub truncated_tail: bool,
}

fn digest(tag: u8, payload: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update([tag])
        .chain_update((payload.len() as u32).to_be_bytes())
        .chain_update(payload)
        .finalize()
        .into()
}

impl Store {
    /// Opens (or creates) the store in `dir`, handing each record it holds to `replay` in
    /// order. Records stream from the file; the whole log is never in memory at once.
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
        let mut header = MAGIC.to_vec();
        header.extend(genesis_root);
        header.extend(id.to_be_bytes());
        let len = file.metadata()?.len();
        if len == 0 {
            file.write_all(&header)?;
            file.sync_all()?;
            if let Some(d) = path.parent() {
                // Make the new file's directory entry durable too.
                if let Ok(d) = File::open(d) {
                    let _ = d.sync_all();
                }
            }
        }
        file.seek(SeekFrom::Start(0))?;
        let mut r = std::io::BufReader::with_capacity(1 << 20, &file);
        let mut got = vec![0u8; HEADER_LEN as usize];
        if r.read_exact(&mut got).is_err() || got != header {
            return Err(StoreError::WrongNode);
        }
        let mut index = Vec::new();
        let mut checkpoint_seq = 0;
        let mut at = HEADER_LEN;
        let mut truncated_tail = false;
        let mut payload = Vec::new();
        while at < len.max(HEADER_LEN) {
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
                    if b.0.batch_seq != index.len() as u64 + 1 {
                        return Err(StoreError::OutOfOrder { offset: at });
                    }
                    index.push(at);
                    replay(Record::Batch(Box::new(b)))?;
                }
                (TAG_CHECKPOINT, Ok(Msg::Checkpoint(v))) => {
                    checkpoint_seq = checkpoint_seq.max(v.batch_seq);
                    replay(Record::Checkpoint(v))?;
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
        Ok(Self {
            path,
            file,
            index,
            checkpoint_seq,
            fsync: true,
            truncated_tail,
        })
    }

    /// Batches stored, which are 1..=stored_seq.
    pub fn stored_seq(&self) -> u64 {
        self.index.len() as u64
    }

    fn append(&mut self, tag: u8, payload: &[u8]) -> std::io::Result<u64> {
        let at = self.file.metadata()?.len();
        let mut rec = Vec::with_capacity(payload.len() + 37);
        rec.push(tag);
        rec.extend((payload.len() as u32).to_be_bytes());
        rec.extend_from_slice(payload);
        rec.extend(digest(tag, payload));
        self.file.write_all(&rec)?;
        Ok(at)
    }

    /// Appends the next committed batch (`stored_seq() + 1`).
    pub fn append_batch(&mut self, b: &Batch) -> std::io::Result<()> {
        assert_eq!(b.0.batch_seq, self.stored_seq() + 1, "batches in order");
        let payload = codec::encode(&Msg::SyncResponse {
            batches: vec![b.clone()],
        });
        let at = self.append(TAG_BATCH, &payload)?;
        self.index.push(at);
        Ok(())
    }

    /// Appends the votes of a stable checkpoint.
    pub fn append_checkpoint(&mut self, votes: &[CheckpointVote]) -> std::io::Result<()> {
        for v in votes {
            self.append(TAG_CHECKPOINT, &codec::encode(&Msg::Checkpoint(v.clone())))?;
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

    /// Stored batches `from..=to` (at most `max`), read back from the file.
    pub fn read_batches(&self, from: u64, to: u64, max: usize) -> Result<Vec<Batch>, StoreError> {
        let mut f = File::open(&self.path)?;
        let mut out = Vec::new();
        let mut seq = from.max(1);
        while seq <= to.min(self.stored_seq()) && out.len() < max {
            let at = self.index[(seq - 1) as usize];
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
