//! Authenticated peer links (`ff-peer/v1`).
//!
//! Each node dials every peer and only ever writes on the connections it dialed; it only reads
//! on the connections it accepted. A dialer proves who it is before anything else:
//!
//! 1. the acceptor sends a fresh 32-byte challenge;
//! 2. the dialer answers with its replica id and a signature by its replica (vote) key over
//!    `sha256("ff-peer-hello/v1" ‖ network ‖ challenge ‖ dialer id ‖ acceptor id)`.
//!
//! `network` is the genesis state root, so nodes built from different genesis books refuse each
//! other. Every frame read on an accepted connection is then attributed to that peer, which is
//! what the replica's `from` relies on. Frames are a `u32` big-endian length and one encoded
//! message ([`crate::codec`]), or a whole checkpoint for a peer too far behind for the log.
//!
//! The links authenticate peers but do not encrypt. Replica traffic carries signed requests and
//! batch data, no secrets; it should still run on a private network (open item: TLS or Noise).

use crate::codec::{self, Wire, MAX_FRAME};
use k256::ecdsa::signature::{Signer, Verifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// A peer must finish the handshake within this long.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Messages queued for one peer while its link is down or slow; more are dropped (the protocol
/// tolerates loss: view changes and sync requests recover).
pub const SEND_QUEUE: usize = 4096;

fn hello_digest(network: &[u8; 32], challenge: &[u8; 32], from: u32, to: u32) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"ff-peer-hello/v1")
        .chain_update(network)
        .chain_update(challenge)
        .chain_update(from.to_be_bytes())
        .chain_update(to.to_be_bytes())
        .finalize()
        .into()
}

#[derive(Debug)]
pub enum LinkError {
    Io(std::io::Error),
    Timeout,
    UnknownPeer(u32),
    BadSignature(u32),
    FrameTooLong(usize),
    Codec(codec::CodecError),
}

impl From<std::io::Error> for LinkError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub async fn read_frame(s: &mut TcpStream) -> Result<Vec<u8>, LinkError> {
    let n = s.read_u32().await? as usize;
    if n > MAX_FRAME {
        return Err(LinkError::FrameTooLong(n));
    }
    let mut b = vec![0; n];
    s.read_exact(&mut b).await?;
    Ok(b)
}

pub async fn write_frame(s: &mut TcpStream, b: &[u8]) -> Result<(), LinkError> {
    if b.len() > MAX_FRAME {
        return Err(LinkError::FrameTooLong(b.len()));
    }
    s.write_u32(b.len() as u32).await?;
    s.write_all(b).await?;
    Ok(())
}

/// Acceptor side: challenge the dialer and return its verified replica id.
pub async fn accept_hello(
    s: &mut TcpStream,
    me: u32,
    network: &[u8; 32],
    peers: &[VerifyingKey],
) -> Result<u32, LinkError> {
    let mut challenge = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut challenge);
    let run = async {
        s.write_all(&challenge).await?;
        let from = s.read_u32().await?;
        let mut sig = [0u8; 64];
        s.read_exact(&mut sig).await?;
        let key = peers
            .get(from as usize)
            .filter(|_| from != me)
            .ok_or(LinkError::UnknownPeer(from))?;
        let sig = Signature::from_slice(&sig).map_err(|_| LinkError::BadSignature(from))?;
        key.verify(&hello_digest(network, &challenge, from, me), &sig)
            .map_err(|_| LinkError::BadSignature(from))?;
        Ok(from)
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, run)
        .await
        .map_err(|_| LinkError::Timeout)?
}

/// Dialer side: answer the acceptor's challenge.
pub async fn dial_hello(
    s: &mut TcpStream,
    me: u32,
    to: u32,
    network: &[u8; 32],
    key: &SigningKey,
) -> Result<(), LinkError> {
    let run = async {
        let mut challenge = [0u8; 32];
        s.read_exact(&mut challenge).await?;
        let sig: Signature = key.sign(&hello_digest(network, &challenge, me, to));
        s.write_u32(me).await?;
        s.write_all(&sig.to_bytes()).await?;
        Ok(())
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, run)
        .await
        .map_err(|_| LinkError::Timeout)?
}

/// Accepts peer connections forever; every message read goes to `inbound` as `(from, msg)`.
/// A connection that fails the handshake, or sends a frame that does not decode, is closed.
pub async fn serve(
    listener: TcpListener,
    me: u32,
    network: [u8; 32],
    peers: Vec<VerifyingKey>,
    inbound: mpsc::Sender<(u32, Wire)>,
) {
    loop {
        let Ok((mut s, addr)) = listener.accept().await else {
            continue;
        };
        let peers = peers.clone();
        let inbound = inbound.clone();
        tokio::spawn(async move {
            let from = match accept_hello(&mut s, me, &network, &peers).await {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("ff-node {me}: refused peer connection from {addr}: {e:?}");
                    return;
                }
            };
            loop {
                let frame = match read_frame(&mut s).await {
                    Ok(f) => f,
                    Err(LinkError::Io(_)) => return,
                    Err(e) => {
                        eprintln!("ff-node {me}: closing link from peer {from}: {e:?}");
                        return;
                    }
                };
                match codec::decode_wire(&frame) {
                    Ok(m) => {
                        if inbound.send((from, m)).await.is_err() {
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

/// Dials peer `to` at `addr` and writes every message from `rx`, reconnecting with backoff.
/// A message whose write fails is lost; the protocol recovers it.
pub async fn dial(
    me: u32,
    to: u32,
    addr: String,
    network: [u8; 32],
    key: SigningKey,
    mut rx: mpsc::Receiver<Wire>,
) {
    let mut backoff = Duration::from_millis(50);
    loop {
        let mut s = match TcpStream::connect(&addr).await {
            Ok(s) => s,
            Err(_) => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(2));
                continue;
            }
        };
        let _ = s.set_nodelay(true);
        if let Err(e) = dial_hello(&mut s, me, to, &network, &key).await {
            eprintln!("ff-node {me}: handshake with peer {to} failed: {e:?}");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(2));
            continue;
        }
        backoff = Duration::from_millis(50);
        while let Some(m) = rx.recv().await {
            let mut failed = false;
            let parts = match m {
                Wire::Msg(m) => codec::split_for_send(m)
                    .into_iter()
                    .map(Wire::Msg)
                    .collect(),
                w => vec![w],
            };
            for part in parts {
                if write_frame(&mut s, &codec::encode_wire(&part))
                    .await
                    .is_err()
                {
                    failed = true;
                    break;
                }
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
