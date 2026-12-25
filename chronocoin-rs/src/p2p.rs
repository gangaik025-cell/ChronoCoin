//! Pure-stdlib binary TCP P2P protocol using `CC01` length-prefixed framing.
//!
//! Features:
//! - Strict `Hello` handshake (`protocol_version`, `chain_id`, `genesis_hash`)
//! - `GetBlocks` / `Block` sync, `Tx` relay, `Ping`/`Pong`, `GetPeers`/`Peers`
//! - `MAX_FRAME_BYTES` cap, short socket timeouts, peer cap (`32`), and misbehavior tracking.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::chain::{block_hash, BlockV1, ChainState};
use crate::native::{MlDsa65, RandomXLight};
use crate::storage::{decode_block_v1, encode_block_v1, BlockStore};
use crate::wire::{decode_tx_v1, encode_frame_v1, encode_tx_v1, WireError, MAX_FRAME_BYTES, WIRE_MAGIC};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_PEERS: usize = 32;
pub const BAN_THRESHOLD: u32 = 5;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Hello = 0x01,
    Ping = 0x02,
    Pong = 0x03,
    GetBlocks = 0x04,
    Block = 0x05,
    Tx = 0x06,
    GetPeers = 0x07,
    Peers = 0x08,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Hello),
            0x02 => Some(Self::Ping),
            0x03 => Some(Self::Pong),
            0x04 => Some(Self::GetBlocks),
            0x05 => Some(Self::Block),
            0x06 => Some(Self::Tx),
            0x07 => Some(Self::GetPeers),
            0x08 => Some(Self::Peers),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloMsg {
    pub protocol_version: u16,
    pub chain_id: String,
    pub height: u64,
    pub total_work: u128,
    pub genesis_hash: [u8; 32],
}

pub fn encode_hello(h: &HelloMsg) -> Vec<u8> {
    let cid = h.chain_id.as_bytes();
    let mut out = Vec::with_capacity(2 + 4 + cid.len() + 8 + 16 + 32);
    out.extend_from_slice(&h.protocol_version.to_le_bytes());
    out.extend_from_slice(&(cid.len() as u32).to_le_bytes());
    out.extend_from_slice(cid);
    out.extend_from_slice(&h.height.to_le_bytes());
    out.extend_from_slice(&h.total_work.to_le_bytes());
    out.extend_from_slice(&h.genesis_hash);
    out
}

pub fn decode_hello(buf: &[u8]) -> Result<HelloMsg, WireError> {
    if buf.len() < 6 {
        return Err(WireError::Truncated("hello header"));
    }
    let protocol_version = u16::from_le_bytes(buf[0..2].try_into().unwrap());
    let cid_len = u32::from_le_bytes(buf[2..6].try_into().unwrap()) as usize;
    if cid_len > 128 {
        return Err(WireError::LengthExceeded {
            field: "chain_id",
            len: cid_len,
            max: 128,
        });
    }
    let needed = 6 + cid_len + 8 + 16 + 32;
    if buf.len() != needed {
        return Err(WireError::FrameLengthMismatch);
    }
    let chain_id = std::str::from_utf8(&buf[6..6 + cid_len])
        .map_err(|_| WireError::InvalidUtf8("chain_id"))?
        .to_owned();
    let mut off = 6 + cid_len;
    let height = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
    off += 8;
    let total_work = u128::from_le_bytes(buf[off..off + 16].try_into().unwrap());
    off += 16;
    let genesis_hash: [u8; 32] = buf[off..off + 32].try_into().unwrap();
    Ok(HelloMsg {
        protocol_version,
        chain_id,
        height,
        total_work,
        genesis_hash,
    })
}

pub fn write_frame(stream: &mut TcpStream, msg_type: MsgType, payload: &[u8]) -> Result<(), String> {
    let frame = encode_frame_v1(msg_type as u8, payload).map_err(|e| e.to_string())?;
    stream.write_all(&frame).map_err(|e| format!("write frame failed: {e}"))?;
    stream.flush().map_err(|e| format!("flush failed: {e}"))
}

pub fn read_frame(stream: &mut TcpStream) -> Result<(MsgType, Vec<u8>), String> {
    let mut hdr = [0u8; 9];
    stream.read_exact(&mut hdr).map_err(|e| format!("read header failed: {e}"))?;
    if hdr[0..4] != WIRE_MAGIC {
        return Err("invalid CC01 magic".to_string());
    }
    let msg_type = MsgType::from_u8(hdr[4]).ok_or_else(|| format!("unknown msg_type {}", hdr[4]))?;
    let len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(format!("frame length {len} exceeds {MAX_FRAME_BYTES}"));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload).map_err(|e| format!("read payload failed: {e}"))?;
    }
    Ok((msg_type, payload))
}

#[derive(Clone)]
pub struct P2pNode {
    pub chain: Arc<Mutex<ChainState>>,
    pub store: Arc<BlockStore>,
    pub peers: Arc<Mutex<HashSet<String>>>,
    pub scores: Arc<Mutex<HashMap<String, u32>>>,
}

impl P2pNode {
    pub fn new(chain: ChainState, store: BlockStore) -> Self {
        Self {
            chain: Arc::new(Mutex::new(chain)),
            store: Arc::new(store),
            peers: Arc::new(Mutex::new(HashSet::new())),
            scores: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn add_peer(&self, addr: &str) -> bool {
        let trimmed = addr.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return false;
        }
        let mut peers = self.peers.lock().unwrap();
        if peers.len() >= MAX_PEERS && !peers.contains(trimmed) {
            return false;
        }
        peers.insert(trimmed.to_string())
    }

    pub fn record_misbehavior(&self, peer: &str, penalty: u32) -> bool {
        let mut scores = self.scores.lock().unwrap();
        let entry = scores.entry(peer.to_string()).or_insert(0);
        *entry = entry.saturating_add(penalty);
        *entry >= BAN_THRESHOLD
    }

    fn local_hello(&self) -> HelloMsg {
        let c = self.chain.lock().unwrap();
        HelloMsg {
            protocol_version: PROTOCOL_VERSION,
            chain_id: c.chain_id.clone(),
            height: c.height(),
            total_work: c.total_work,
            genesis_hash: block_hash(&c.blocks[0].header).expect("genesis hash"),
        }
    }

    /// Spawn a background TCP listener serving `Hello`, `Ping`, `GetBlocks`, `GetPeers`, and `Tx`.
    pub fn spawn_server(&self, bind_addr: &str) -> Result<String, String> {
        let listener = TcpListener::bind(bind_addr).map_err(|e| format!("bind failed: {e}"))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?
            .to_string();
        let node = self.clone();
        thread::spawn(move || {
            for incoming in listener.incoming().flatten() {
                let n = node.clone();
                thread::spawn(move || {
                    let _ = handle_connection(n, incoming);
                });
            }
        });
        Ok(local_addr)
    }

    /// Connect to `peer_addr`, verify `Hello` handshake, and sync missing blocks via `GetBlocks`.
    pub fn sync_from_peer(
        &self,
        peer_addr: &str,
        now_utc: u64,
        rx: &mut RandomXLight,
        mldsa: Option<&MlDsa65>,
    ) -> Result<usize, String> {
        if *self.scores.lock().unwrap().get(peer_addr).unwrap_or(&0) >= BAN_THRESHOLD {
            return Err(format!("peer {peer_addr} is banned"));
        }
        let mut stream = TcpStream::connect(peer_addr)
            .map_err(|e| format!("connect {peer_addr} failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

        let local = self.local_hello();
        write_frame(&mut stream, MsgType::Hello, &encode_hello(&local))?;
        let (resp_type, resp_payload) = read_frame(&mut stream)?;
        if resp_type != MsgType::Hello {
            self.record_misbehavior(peer_addr, 2);
            return Err("expected Hello response".to_string());
        }
        let remote = decode_hello(&resp_payload).map_err(|e| {
            self.record_misbehavior(peer_addr, 2);
            e.to_string()
        })?;
        if remote.protocol_version != PROTOCOL_VERSION
            || remote.chain_id != local.chain_id
            || remote.genesis_hash != local.genesis_hash
        {
            self.record_misbehavior(peer_addr, BAN_THRESHOLD);
            return Err(format!(
                "handshake mismatch with {peer_addr}: remote chain={} v={}",
                remote.chain_id, remote.protocol_version
            ));
        }

        self.add_peer(peer_addr);
        if remote.height <= local.height {
            return Ok(0);
        }

        let from_height = local.height + 1;
        write_frame(&mut stream, MsgType::GetBlocks, &from_height.to_le_bytes())?;

        let mut synced = 0usize;
        for _ in from_height..=remote.height {
            let (mt, payload) = read_frame(&mut stream)?;
            if mt != MsgType::Block {
                self.record_misbehavior(peer_addr, 2);
                return Err("expected Block frame during sync".to_string());
            }
            let block: BlockV1 = decode_block_v1(&payload).map_err(|e| {
                self.record_misbehavior(peer_addr, 2);
                e.to_string()
            })?;
            {
                let mut c = self.chain.lock().unwrap();
                c.add_block(block.clone(), now_utc, rx, mldsa).map_err(|e| {
                    self.record_misbehavior(peer_addr, 3);
                    format!("sync rejected block: {e}")
                })?;
            }
            self.store.append_block(&block)?;
            synced += 1;
        }
        Ok(synced)
    }

    /// Best-effort async broadcast of a transaction to known peers.
    pub fn broadcast_tx(&self, tx: &crate::wire::TxV1) {
        let Ok(payload) = encode_tx_v1(tx) else {
            return;
        };
        let peers: Vec<String> = self.peers.lock().unwrap().iter().cloned().collect();
        let hello = encode_hello(&self.local_hello());
        for peer in peers {
            let p = payload.clone();
            let h = hello.clone();
            thread::spawn(move || {
                if let Ok(mut s) = TcpStream::connect(&peer) {
                    let _ = s.set_read_timeout(Some(IO_TIMEOUT));
                    let _ = s.set_write_timeout(Some(IO_TIMEOUT));
                    let _ = write_frame(&mut s, MsgType::Hello, &h);
                    let _ = read_frame(&mut s);
                    let _ = write_frame(&mut s, MsgType::Tx, &p);
                }
            });
        }
    }
}

fn handle_connection(node: P2pNode, mut stream: TcpStream) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    let (mt, payload) = read_frame(&mut stream)?;
    if mt != MsgType::Hello {
        return Err("first frame must be Hello".to_string());
    }
    let remote = decode_hello(&payload).map_err(|e| e.to_string())?;
    let local = node.local_hello();
    write_frame(&mut stream, MsgType::Hello, &encode_hello(&local))?;
    if remote.protocol_version != PROTOCOL_VERSION
        || remote.chain_id != local.chain_id
        || remote.genesis_hash != local.genesis_hash
    {
        return Err("handshake mismatch".to_string());
    }

    loop {
        let (msg_type, body) = match read_frame(&mut stream) {
            Ok(frame) => frame,
            Err(_) => return Ok(()),
        };
        match msg_type {
            MsgType::Ping => write_frame(&mut stream, MsgType::Pong, &[])?,
            MsgType::GetBlocks => {
                if body.len() != 8 {
                    return Err("invalid GetBlocks length".to_string());
                }
                let from = u64::from_le_bytes(body[0..8].try_into().unwrap()) as usize;
                let blocks: Vec<BlockV1> = {
                    let c = node.chain.lock().unwrap();
                    if from < c.blocks.len() {
                        c.blocks[from..].to_vec()
                    } else {
                        Vec::new()
                    }
                };
                for block in blocks {
                    let encoded = encode_block_v1(&block).map_err(|e| e.to_string())?;
                    write_frame(&mut stream, MsgType::Block, &encoded)?;
                }
            }
            MsgType::GetPeers => {
                let peers: Vec<String> = node.peers.lock().unwrap().iter().cloned().collect();
                let mut buf = Vec::new();
                buf.extend_from_slice(&(peers.len() as u32).to_le_bytes());
                for p in peers {
                    let b = p.as_bytes();
                    buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
                    buf.extend_from_slice(b);
                }
                write_frame(&mut stream, MsgType::Peers, &buf)?;
            }
            MsgType::Tx => {
                if let Ok(tx) = decode_tx_v1(&body) {
                    let mldsa = MlDsa65::load().ok();
                    let _ = node.chain.lock().unwrap().submit_tx(tx, mldsa.as_ref());
                }
            }
            _ => {}
        }
    }
}
