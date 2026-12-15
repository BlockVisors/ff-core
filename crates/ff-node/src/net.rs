//! Authenticated, encrypted peer links (`ff-peer/v2`).
//!
//! Each node dials every peer and only ever writes on the connections it dialed; it only reads
//! on the connections it accepted. Before anything else the two sides prove who they are to
//! each other and agree a key:
//!
//! 1. dialer → acceptor: dialer id, acceptor id, a fresh X25519 public key `e_d`;
//! 2. acceptor → dialer: a fresh X25519 public key `e_a`, and a signature by the acceptor's
//!    replica (vote) key over `sha256("ff-peer-accept/v2" ‖ T)`;
//! 3. dialer → acceptor: a signature by the dialer's replica key over `sha256("ff-peer-dial/v2" ‖ T)`,
//!
//! where `T = sha256("ff-peer/v2" ‖ network ‖ dialer id ‖ acceptor id ‖ e_d ‖ e_a)`. Each side
//! checks the other's signature against the key the configuration lists for that replica.
//! `network` is the genesis state root, so nodes built from different genesis books refuse each
//! other. The link key is HKDF-SHA256 over the X25519 shared secret, salted with `T`; the
//! ephemeral keys are dropped after the handshake (forward secrecy).
//!
//! Frames are then a `u32` big-endian length and a ChaCha20-Poly1305 ciphertext of one encoded
//! message ([`crate::codec`]) or checkpoint. The nonce is the frame's position in the link, so
//! a frame that is altered, dropped, replayed or reordered fails to open and closes the link.
//! The length is the associated data. Every frame read on an accepted connection is attributed
//! to the peer that signed the handshake, which is what the replica's `from` relies on.

use crate::codec::{self, Wire, MAX_FRAME};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use k256::ecdsa::signature::{Signer, Verifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// A peer must finish the handshake within this long.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Messages queued for one peer while its link is down or slow; more are dropped (the protocol
/// tolerates loss: view changes and sync requests recover).
pub const SEND_QUEUE: usize = 4096;

/// A message for a peer, and when the event loop queued it.
pub type Outbound = (Wire, Instant);
/// A message from a peer, and when its link decoded it.
pub type Inbound = (u32, Wire, Instant);
/// Where a node's link tasks record their timing.
pub type LinkTimes = Arc<Mutex<crate::timing::LinkTiming>>;

fn note(t: &LinkTimes, f: impl FnOnce(&mut crate::timing::LinkTiming)) {
    if let Ok(mut g) = t.lock() {
        f(&mut g);
    }
}

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}
/// The AEAD tag on every frame.
pub const TAG: usize = 16;

fn transcript(network: &[u8; 32], from: u32, to: u32, e_d: &[u8; 32], e_a: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"ff-peer/v2")
        .chain_update(network)
        .chain_update(from.to_be_bytes())
        .chain_update(to.to_be_bytes())
        .chain_update(e_d)
        .chain_update(e_a)
        .finalize()
        .into()
}

fn role_digest(role: &[u8], t: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(role)
        .chain_update(t)
        .finalize()
        .into()
}

fn link_cipher(shared: &x25519_dalek::SharedSecret, t: &[u8; 32]) -> ChaCha20Poly1305 {
    let mut k = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(Some(t), shared.as_bytes())
        .expand(b"ff-peer/v2 dialer->acceptor", &mut k)
        .expect("32 bytes is a valid HKDF length");
    ChaCha20Poly1305::new(Key::from_slice(&k))
}

/// One direction of a link: the cipher and the position of the next frame.
pub struct Sealer {
    cipher: ChaCha20Poly1305,
    next: u64,
}

impl Sealer {
    fn nonce(&mut self) -> Result<Nonce, LinkError> {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.next.to_be_bytes());
        self.next = self.next.checked_add(1).ok_or(LinkError::Exhausted)?;
        Ok(*Nonce::from_slice(&n))
    }

    /// The frame for `b`: its length (ciphertext and tag) and the ciphertext.
    pub fn seal(&mut self, b: &[u8]) -> Result<Vec<u8>, LinkError> {
        if b.len() > MAX_FRAME {
            return Err(LinkError::FrameTooLong(b.len()));
        }
        let len = ((b.len() + TAG) as u32).to_be_bytes();
        let n = self.nonce()?;
        let c = self
            .cipher
            .encrypt(&n, Payload { msg: b, aad: &len })
            .map_err(|_| LinkError::Crypto)?;
        let mut f = Vec::with_capacity(4 + c.len());
        f.extend_from_slice(&len);
        f.extend_from_slice(&c);
        Ok(f)
    }

    /// Opens the next frame, given its length word and ciphertext.
    pub fn open(&mut self, len: u32, c: &[u8]) -> Result<Vec<u8>, LinkError> {
        let nonce = self.nonce()?;
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: c,
                    aad: &len.to_be_bytes(),
                },
            )
            .map_err(|_| LinkError::Crypto)
    }

    pub async fn write(&mut self, s: &mut TcpStream, b: &[u8]) -> Result<(), LinkError> {
        let f = self.seal(b)?;
        s.write_all(&f).await?;
        Ok(())
    }

    pub async fn read(&mut self, s: &mut TcpStream) -> Result<Vec<u8>, LinkError> {
        let (len, c) = Self::read_sealed(s).await?;
        self.open(len, &c)
    }

    /// One sealed frame off the stream, not yet opened.
    async fn read_sealed(s: &mut TcpStream) -> Result<(u32, Vec<u8>), LinkError> {
        let len = s.read_u32().await?;
        let n = len as usize;
        if !(TAG..=MAX_FRAME + TAG).contains(&n) {
            return Err(LinkError::FrameTooLong(n));
        }
        let mut c = vec![0; n];
        s.read_exact(&mut c).await?;
        Ok((len, c))
    }
}

#[derive(Debug)]
pub enum LinkError {
    Io(std::io::Error),
    Timeout,
    UnknownPeer(u32),
    BadSignature(u32),
    /// The handshake names a different acceptor, or a key exchange that contributes nothing.
    BadHello,
    FrameTooLong(usize),
    /// A frame that does not open: altered, replayed, reordered or from someone else.
    Crypto,
    /// 2^64 frames on one link.
    Exhausted,
    Codec(codec::CodecError),
}

impl From<std::io::Error> for LinkError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn ephemeral() -> (x25519_dalek::EphemeralSecret, [u8; 32]) {
    let sk = x25519_dalek::EphemeralSecret::random_from_rng(rand_core::OsRng);
    let pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
    (sk, pk)
}

/// Acceptor side: authenticate the dialer, prove this node to it, and return its verified
/// replica id and the key to open its frames.
pub async fn accept_hello(
    s: &mut TcpStream,
    me: u32,
    network: &[u8; 32],
    key: &SigningKey,
    peers: &[VerifyingKey],
) -> Result<(u32, Sealer), LinkError> {
    let run = async {
        let from = s.read_u32().await?;
        let to = s.read_u32().await?;
        let mut e_d = [0u8; 32];
        s.read_exact(&mut e_d).await?;
        let peer = peers
            .get(from as usize)
            .filter(|_| from != me)
            .ok_or(LinkError::UnknownPeer(from))?;
        if to != me {
            return Err(LinkError::BadHello);
        }
        let (sk, e_a) = ephemeral();
        let t = transcript(network, from, me, &e_d, &e_a);
        let sig: Signature = key.sign(&role_digest(b"ff-peer-accept/v2", &t));
        s.write_all(&e_a).await?;
        s.write_all(&sig.to_bytes()).await?;
        let mut sig = [0u8; 64];
        s.read_exact(&mut sig).await?;
        let sig = Signature::from_slice(&sig).map_err(|_| LinkError::BadSignature(from))?;
        peer.verify(&role_digest(b"ff-peer-dial/v2", &t), &sig)
            .map_err(|_| LinkError::BadSignature(from))?;
        let shared = sk.diffie_hellman(&x25519_dalek::PublicKey::from(e_d));
        if !shared.was_contributory() {
            return Err(LinkError::BadHello);
        }
        Ok((
            from,
            Sealer {
                cipher: link_cipher(&shared, &t),
                next: 0,
            },
        ))
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, run)
        .await
        .map_err(|_| LinkError::Timeout)?
}

/// Dialer side: check that the acceptor is replica `to`, prove this node, and return the key
/// to seal frames with.
pub async fn dial_hello(
    s: &mut TcpStream,
    me: u32,
    to: u32,
    network: &[u8; 32],
    key: &SigningKey,
    peer: &VerifyingKey,
) -> Result<Sealer, LinkError> {
    let run = async {
        let (sk, e_d) = ephemeral();
        s.write_u32(me).await?;
        s.write_u32(to).await?;
        s.write_all(&e_d).await?;
        let mut e_a = [0u8; 32];
        s.read_exact(&mut e_a).await?;
        let mut sig = [0u8; 64];
        s.read_exact(&mut sig).await?;
        let t = transcript(network, me, to, &e_d, &e_a);
        let sig = Signature::from_slice(&sig).map_err(|_| LinkError::BadSignature(to))?;
        peer.verify(&role_digest(b"ff-peer-accept/v2", &t), &sig)
            .map_err(|_| LinkError::BadSignature(to))?;
        let shared = sk.diffie_hellman(&x25519_dalek::PublicKey::from(e_a));
        if !shared.was_contributory() {
            return Err(LinkError::BadHello);
        }
        let mine: Signature = key.sign(&role_digest(b"ff-peer-dial/v2", &t));
        s.write_all(&mine.to_bytes()).await?;
        Ok(Sealer {
            cipher: link_cipher(&shared, &t),
            next: 0,
        })
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, run)
        .await
        .map_err(|_| LinkError::Timeout)?
}

/// Accepts peer connections forever; every message read goes to `inbound` as `(from, msg)`.
/// A connection that fails the handshake, or sends a frame that does not decode, is closed.
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    listener: TcpListener,
    me: u32,
    network: [u8; 32],
    key: SigningKey,
    peers: Vec<VerifyingKey>,
    inbound: mpsc::Sender<Inbound>,
    times: LinkTimes,
    memo: Arc<ff_replica::memo::VerifyMemo>,
) {
    loop {
        let Ok((mut s, addr)) = listener.accept().await else {
            continue;
        };
        let peers = peers.clone();
        let key = key.clone();
        let inbound = inbound.clone();
        let times = times.clone();
        let memo = memo.clone();
        tokio::spawn(async move {
            let (from, mut link) = match accept_hello(&mut s, me, &network, &key, &peers).await {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("ff-node {me}: refused peer connection from {addr}: {e:?}");
                    return;
                }
            };
            loop {
                let (len, sealed) = match Sealer::read_sealed(&mut s).await {
                    Ok(f) => f,
                    Err(LinkError::Io(_)) => return,
                    Err(e) => {
                        eprintln!("ff-node {me}: closing link from peer {from}: {e:?}");
                        return;
                    }
                };
                let t = Instant::now();
                let frame = match link.open(len, &sealed) {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!("ff-node {me}: closing link from peer {from}: {e:?}");
                        return;
                    }
                };
                match codec::decode_wire(&frame) {
                    Ok(m) => {
                        let decoded = Instant::now();
                        note(&times, |x| x.recv_decode.record(ns(decoded - t)));
                        // Signatures the replica will check, checked here first on worker
                        // threads (several at once); the replica finds the results in the memo.
                        let m = match prefill(&memo, &peers, m).await {
                            Some(m) => m,
                            None => return,
                        };
                        let done = Instant::now();
                        note(&times, |x| x.recv_verify.record(ns(done - decoded)));
                        if inbound.send((from, m, done)).await.is_err() {
                            return;
                        }
                    }
                    Err(e) => {
                        eprintln!("ff-node {me}: closing link from peer {from}: {e:?}");
                        return;
                    }
                }
            }
        });
    }
}

/// Checks the signatures in `m` that the replica will check (a vote, a certificate's votes,
/// a proposal's requests) into `memo`, off the async workers. Each link checks its own
/// messages, so messages from different peers are checked at the same time; one message's
/// checks run on one thread (splitting them over threads was slower on a 4-vCPU dev VM
/// running 4 nodes, and requests are mostly checked already when clients submit them). Returns `m`; `None` only if
/// the blocking pool is gone (the node is stopping).
async fn prefill(
    memo: &Arc<ff_replica::memo::VerifyMemo>,
    peers: &[VerifyingKey],
    m: Wire,
) -> Option<Wire> {
    use ff_replica::Msg;
    let busy = match &m {
        Wire::Msg(Msg::Vote(_) | Msg::PrepareQc(_) | Msg::CommitQc(_)) => true,
        Wire::Msg(Msg::Propose { body, .. }) => !body.requests.is_empty(),
        _ => false,
    };
    if !busy {
        return Some(m);
    }
    let (memo, peers) = (memo.clone(), peers.to_vec());
    tokio::task::spawn_blocking(move || {
        match &m {
            Wire::Msg(Msg::Vote(v)) => memo.prefill_votes(std::slice::from_ref(v), &peers, 1),
            Wire::Msg(Msg::PrepareQc(q) | Msg::CommitQc(q)) => {
                memo.prefill_votes(&q.votes, &peers, 1)
            }
            Wire::Msg(Msg::Propose { body, .. }) => memo.prefill_requests(&body.requests, 1),
            _ => {}
        }
        m
    })
    .await
    .ok()
}

/// A message that waited this long for its link is dropped instead of sent.
pub const STALE_AFTER: Duration = Duration::from_secs(2);

/// Drops every message queued for a peer this node cannot reach.
fn drop_queued(rx: &mut mpsc::Receiver<Outbound>, times: &LinkTimes) {
    let mut n = 0;
    while rx.try_recv().is_ok() {
        n += 1;
    }
    if n > 0 {
        note(times, |x| x.dropped += n);
    }
}

/// Dials peer `to` at `addr` and writes every message from `rx`, reconnecting with backoff.
/// A message whose write fails is lost; the protocol recovers it. So are the messages queued
/// while the peer cannot be reached, and any message that waited [`STALE_AFTER`]: they are
/// dropped rather than held (a peer that comes back would otherwise get thousands of stale
/// proposals and votes before anything current, and the queue holds every one in memory).
#[allow(clippy::too_many_arguments)]
pub async fn dial(
    me: u32,
    to: u32,
    addr: String,
    network: [u8; 32],
    key: SigningKey,
    peer: VerifyingKey,
    mut rx: mpsc::Receiver<Outbound>,
    times: LinkTimes,
) {
    let mut backoff = Duration::from_millis(50);
    loop {
        let mut s = match TcpStream::connect(&addr).await {
            Ok(s) => s,
            Err(_) => {
                drop_queued(&mut rx, &times);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(2));
                continue;
            }
        };
        let _ = s.set_nodelay(true);
        let mut link = match dial_hello(&mut s, me, to, &network, &key, &peer).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("ff-node {me}: handshake with peer {to} failed: {e:?}");
                drop_queued(&mut rx, &times);
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(2));
                continue;
            }
        };
        backoff = Duration::from_millis(50);
        while let Some((m, queued)) = rx.recv().await {
            let waited = queued.elapsed();
            if waited >= STALE_AFTER {
                note(&times, |x| x.dropped += 1);
                continue;
            }
            note(&times, |x| x.send_queue_wait.record(ns(waited)));
            let mut failed = false;
            let parts = match m {
                Wire::Msg(m) => codec::split_for_send(m)
                    .into_iter()
                    .map(Wire::Msg)
                    .collect(),
                w => vec![w],
            };
            for part in parts {
                let t = Instant::now();
                let Ok(f) = link.seal(&codec::encode_wire(&part)) else {
                    failed = true;
                    break;
                };
                let sealed = Instant::now();
                if s.write_all(&f).await.is_err() {
                    failed = true;
                    break;
                }
                note(&times, |x| {
                    x.send_encode.record(ns(sealed - t));
                    x.send_write.record(ns(sealed.elapsed()));
                });
            }
            if failed {
                break;
            }
        }
        if rx.is_closed() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Sealer, Sealer) {
        let k = [9u8; 32];
        let mk = || Sealer {
            cipher: ChaCha20Poly1305::new(Key::from_slice(&k)),
            next: 0,
        };
        (mk(), mk())
    }

    fn split(f: &[u8]) -> (u32, &[u8]) {
        (u32::from_be_bytes(f[..4].try_into().unwrap()), &f[4..])
    }

    #[test]
    fn frames_open_in_order_and_nothing_else_does() {
        let (mut tx, mut rx) = pair();
        let a = tx.seal(b"first").unwrap();
        let b = tx.seal(b"second").unwrap();
        assert_ne!(&a[4..9], b"first", "encrypted");
        let (l, c) = split(&a);
        assert_eq!(rx.open(l, c).unwrap(), b"first");
        let (lb, cb) = split(&b);
        assert_eq!(rx.open(lb, cb).unwrap(), b"second");
        // A replayed frame does not open: its position has passed. (A failure closes the link.)
        assert!(matches!(rx.open(l, c), Err(LinkError::Crypto)));

        // Reordered, altered body, or altered length: refused.
        let (mut tx, _) = pair();
        let f1 = tx.seal(b"one").unwrap();
        let f2 = tx.seal(b"two").unwrap();
        let (_, mut rx) = pair();
        let (l, c) = split(&f2);
        assert!(matches!(rx.open(l, c), Err(LinkError::Crypto)));
        let (_, mut rx) = pair();
        let mut bad = f1.clone();
        bad[6] ^= 1;
        let (l, c) = split(&bad);
        assert!(matches!(rx.open(l, c), Err(LinkError::Crypto)));
        let (_, mut rx) = pair();
        let (l, c) = split(&f1);
        assert!(matches!(rx.open(l + 1, c), Err(LinkError::Crypto)));
        // Another link's key: refused.
        let mut other = Sealer {
            cipher: ChaCha20Poly1305::new(Key::from_slice(&[8u8; 32])),
            next: 0,
        };
        let (l, c) = split(&f1);
        assert!(matches!(other.open(l, c), Err(LinkError::Crypto)));
    }
}
