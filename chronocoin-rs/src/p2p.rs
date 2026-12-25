//! Pure-stdlib binary TCP P2P protocol using `CC01` length-prefixed framing.
//!
//! Features:
//! - Strict `Hello` handshake (`protocol_version`, `chain_id`, `genesis_hash`)
//! - Header-first IBD (`GetHeaders`/`Headers`), `GetBlocks`/`Block` sync, orphan pool
//! - Compact block relay (`GetCompactBlock`/`CompactBlock`, `GetBlockTxns`/`BlockTxns`)
//! - `Tx` relay, `Ping`/`Pong`, `GetPeers`/`Peers` gossip
//! - `MAX_FRAME_BYTES` cap, short socket timeouts, inbound/outbound caps (`24`/`8`),
//!   `/16` IPv4 (`/32` IPv6) subnet bucketing, exponential reconnect backoff, and ban scoring.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::chain::{block_hash, BlockV1, ChainState, OrphanPool};
use crate::compact::{
    build_compact_block, decode_compact_block, encode_compact_block,
    reconstruct_block_from_mempool, short_tx_id,
};
use crate::native::{MlDsa65, RandomXLight};
use crate::storage::{decode_block_v1, encode_block_v1, BlockStore};
use crate::wire::{
    decode_header_v1, decode_tx_v1, encode_frame_v1, encode_header_v1, encode_tx_v1,
    BlockHeaderV1, TxV1, WireError, MAX_BLOCK_TXS, MAX_FRAME_BYTES, WIRE_MAGIC,
};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_PEERS: usize = 32;
pub const MAX_INBOUND_PEERS: usize = 24;
pub const MAX_OUTBOUND_PEERS: usize = 8;
pub const MAX_PEERS_PER_SUBNET: usize = 4;
pub const MAX_GOSSIP_PEERS: usize = 16;
pub const MAX_HEADERS_PER_MSG: usize = 2_000;
pub const BAN_THRESHOLD: u32 = 5;
pub const BACKOFF_BASE_SECS: u64 = 2;
pub const BACKOFF_MAX_SECS: u64 = 300;
/// Public DNS seeds for initial peer bootstrapping (populated once independent operators run seeds).
pub const DEFAULT_DNS_SEEDS: &[&str] = &[];
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerKind {
    Inbound,
    Outbound,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerBackoff {
    pub failures: u32,
    pub next_retry_unix: u64,
}

/// Extract a `/16` IPv4 or `/32` IPv6 subnet bucket key for basic eclipse/Sybil resistance.
pub fn subnet_key(addr: &str) -> String {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return match sock.ip() {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("{}.{}", o[0], o[1])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("{:x}:{:x}", s[0], s[1])
            }
        };
    }
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    host.trim_matches(['[', ']']).to_ascii_lowercase()
}

/// Resolve `host:port` DNS seed entries using the OS resolver, deduplicating results
/// and discarding unspecified/multicast/malformed entries.
pub fn resolve_dns_seeds(seeds: &[&str]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for seed in seeds {
        let trimmed = seed.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            continue;
        }
        let Ok(addrs) = trimmed.to_socket_addrs() else {
            continue;
        };
        for sock in addrs {
            let ip = sock.ip();
            if ip.is_unspecified() || ip.is_multicast() {
                continue;
            }
            let s = sock.to_string();
            if seen.insert(s.clone()) {
                out.push(s);
            }
        }
    }
    out
}

pub fn encode_peers(peers: &[String]) -> Vec<u8> {
    let capped = &peers[..peers.len().min(MAX_GOSSIP_PEERS)];
    let mut buf = Vec::new();
    buf.extend_from_slice(&(capped.len() as u32).to_le_bytes());
    for p in capped {
        let b = p.as_bytes();
        let len = b.len().min(128);
        buf.extend_from_slice(&(len as u32).to_le_bytes());
        buf.extend_from_slice(&b[..len]);
    }
    buf
}

pub fn decode_peers(buf: &[u8]) -> Result<Vec<String>, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated("peers count"));
    }
    let count = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    if count > MAX_GOSSIP_PEERS {
        return Err(WireError::LengthExceeded {
            field: "peers_count",
            len: count,
            max: MAX_GOSSIP_PEERS,
        });
    }
    let mut off = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let end = off.checked_add(4).ok_or(WireError::Truncated("peer len"))?;
        if end > buf.len() {
            return Err(WireError::Truncated("peer len"));
        }
        let len = u32::from_le_bytes(buf[off..end].try_into().unwrap()) as usize;
        off = end;
        if len == 0 || len > 128 {
            return Err(WireError::LengthExceeded {
                field: "peer_addr",
                len,
                max: 128,
            });
        }
        let s_end = off.checked_add(len).ok_or(WireError::Truncated("peer addr"))?;
        if s_end > buf.len() {
            return Err(WireError::Truncated("peer addr"));
        }
        let addr = std::str::from_utf8(&buf[off..s_end])
            .map_err(|_| WireError::InvalidUtf8("peer_addr"))?
            .to_owned();
        off = s_end;
        out.push(addr);
    }
    if off != buf.len() {
        return Err(WireError::TrailingBytes("peers"));
    }
    Ok(out)
}

pub fn encode_headers(headers: &[BlockHeaderV1]) -> Result<Vec<u8>, WireError> {
    let capped = &headers[..headers.len().min(MAX_HEADERS_PER_MSG)];
    let mut buf = Vec::new();
    buf.extend_from_slice(&(capped.len() as u32).to_le_bytes());
    for h in capped {
        let hb = encode_header_v1(h)?;
        buf.extend_from_slice(&(hb.len() as u32).to_le_bytes());
        buf.extend_from_slice(&hb);
    }
    Ok(buf)
}

pub fn decode_headers(buf: &[u8]) -> Result<Vec<BlockHeaderV1>, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated("headers count"));
    }
    let count = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    if count > MAX_HEADERS_PER_MSG {
        return Err(WireError::LengthExceeded {
            field: "headers_count",
            len: count,
            max: MAX_HEADERS_PER_MSG,
        });
    }
    let mut off = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let end = off.checked_add(4).ok_or(WireError::Truncated("header len"))?;
        if end > buf.len() {
            return Err(WireError::Truncated("header len"));
        }
        let len = u32::from_le_bytes(buf[off..end].try_into().unwrap()) as usize;
        off = end;
        if len == 0 || len > 512 {
            return Err(WireError::LengthExceeded {
                field: "header_bytes",
                len,
                max: 512,
            });
        }
        let h_end = off.checked_add(len).ok_or(WireError::Truncated("header bytes"))?;
        if h_end > buf.len() {
            return Err(WireError::Truncated("header bytes"));
        }
        out.push(decode_header_v1(&buf[off..h_end])?);
        off = h_end;
    }
    if off != buf.len() {
        return Err(WireError::TrailingBytes("headers"));
    }
    Ok(out)
}

pub fn encode_get_block_txns(height: u64, indices: &[u16]) -> Result<Vec<u8>, WireError> {
    if indices.len() > MAX_BLOCK_TXS {
        return Err(WireError::LengthExceeded {
            field: "block_txn_indices",
            len: indices.len(),
            max: MAX_BLOCK_TXS,
        });
    }
    let mut out = Vec::with_capacity(12 + indices.len() * 2);
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&(indices.len() as u32).to_le_bytes());
    for idx in indices {
        out.extend_from_slice(&idx.to_le_bytes());
    }
    Ok(out)
}

pub fn decode_get_block_txns(buf: &[u8]) -> Result<(u64, Vec<u16>), WireError> {
    if buf.len() < 12 {
        return Err(WireError::Truncated("get_block_txns header"));
    }
    let height = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    let count = u32::from_le_bytes(buf[8..12].try_into().unwrap()) as usize;
    if count > MAX_BLOCK_TXS {
        return Err(WireError::LengthExceeded {
            field: "block_txn_indices",
            len: count,
            max: MAX_BLOCK_TXS,
        });
    }
    let needed = 12usize
        .checked_add(count.saturating_mul(2))
        .ok_or(WireError::Truncated("get_block_txns indices"))?;
    if buf.len() != needed {
        return if buf.len() < needed {
            Err(WireError::Truncated("get_block_txns indices"))
        } else {
            Err(WireError::TrailingBytes("get_block_txns"))
        };
    }
    let mut indices = Vec::with_capacity(count);
    let mut off = 12usize;
    for _ in 0..count {
        indices.push(u16::from_le_bytes(buf[off..off + 2].try_into().unwrap()));
        off += 2;
    }
    Ok((height, indices))
}

pub fn encode_block_txns(txs: &[TxV1]) -> Result<Vec<u8>, WireError> {
    if txs.len() > MAX_BLOCK_TXS {
        return Err(WireError::LengthExceeded {
            field: "block_txns",
            len: txs.len(),
            max: MAX_BLOCK_TXS,
        });
    }
    let mut out = Vec::new();
    out.extend_from_slice(&(txs.len() as u32).to_le_bytes());
    for tx in txs {
        let tb = encode_tx_v1(tx)?;
        out.extend_from_slice(&(tb.len() as u32).to_le_bytes());
        out.extend_from_slice(&tb);
    }
    Ok(out)
}

pub fn decode_block_txns(buf: &[u8]) -> Result<Vec<TxV1>, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated("block_txns count"));
    }
    let count = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
    if count > MAX_BLOCK_TXS {
        return Err(WireError::LengthExceeded {
            field: "block_txns",
            len: count,
            max: MAX_BLOCK_TXS,
        });
    }
    let mut off = 4usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let end = off.checked_add(4).ok_or(WireError::Truncated("block_tx len"))?;
        if end > buf.len() {
            return Err(WireError::Truncated("block_tx len"));
        }
        let len = u32::from_le_bytes(buf[off..end].try_into().unwrap()) as usize;
        off = end;
        let t_end = off.checked_add(len).ok_or(WireError::Truncated("block_tx bytes"))?;
        if t_end > buf.len() {
            return Err(WireError::Truncated("block_tx bytes"));
        }
        out.push(decode_tx_v1(&buf[off..t_end])?);
        off = t_end;
    }
    if off != buf.len() {
        return Err(WireError::TrailingBytes("block_txns"));
    }
    Ok(out)
}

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
    GetHeaders = 0x09,
    Headers = 0x0a,
    GetCompactBlock = 0x0b,
    CompactBlock = 0x0c,
    GetBlockTxns = 0x0d,
    BlockTxns = 0x0e,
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
            0x09 => Some(Self::GetHeaders),
            0x0a => Some(Self::Headers),
            0x0b => Some(Self::GetCompactBlock),
            0x0c => Some(Self::CompactBlock),
            0x0d => Some(Self::GetBlockTxns),
            0x0e => Some(Self::BlockTxns),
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
    pub peer_kinds: Arc<Mutex<HashMap<String, PeerKind>>>,
    pub scores: Arc<Mutex<HashMap<String, u32>>>,
    pub backoff: Arc<Mutex<HashMap<String, PeerBackoff>>>,
    pub orphans: Arc<Mutex<OrphanPool>>,
}

impl P2pNode {
    pub fn new(chain: ChainState, store: BlockStore) -> Self {
        Self {
            chain: Arc::new(Mutex::new(chain)),
            store: Arc::new(store),
            peers: Arc::new(Mutex::new(HashSet::new())),
            peer_kinds: Arc::new(Mutex::new(HashMap::new())),
            scores: Arc::new(Mutex::new(HashMap::new())),
            backoff: Arc::new(Mutex::new(HashMap::new())),
            orphans: Arc::new(Mutex::new(OrphanPool::with_default_cap())),
        }
    }

    pub fn add_peer(&self, addr: &str) -> bool {
        self.add_peer_with_kind(addr, PeerKind::Outbound)
    }

    /// Resolve DNS seeds and admit valid unique peers up to outbound and subnet caps.
    pub fn bootstrap_from_dns_seeds(&self, seeds: &[&str]) -> usize {
        let resolved = resolve_dns_seeds(seeds);
        let mut added = 0usize;
        for addr in resolved {
            if self.add_peer_with_kind(&addr, PeerKind::Outbound) {
                added += 1;
            }
        }
        added
    }

    /// Admit a peer enforcing ban checks, global cap, directional cap, and `/16` subnet cap.
    pub fn add_peer_with_kind(&self, addr: &str, kind: PeerKind) -> bool {
        let trimmed = addr.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return false;
        }
        if *self.scores.lock().unwrap().get(trimmed).unwrap_or(&0) >= BAN_THRESHOLD {
            return false;
        }

        let mut peers = self.peers.lock().unwrap();
        if peers.contains(trimmed) {
            return false;
        }
        if peers.len() >= MAX_PEERS {
            return false;
        }

        let mut kinds = self.peer_kinds.lock().unwrap();
        let dir_count = kinds.values().filter(|&&k| k == kind).count();
        let dir_cap = match kind {
            PeerKind::Inbound => MAX_INBOUND_PEERS,
            PeerKind::Outbound => MAX_OUTBOUND_PEERS,
        };
        if dir_count >= dir_cap {
            return false;
        }

        let bucket = subnet_key(trimmed);
        let subnet_count = peers.iter().filter(|p| subnet_key(p) == bucket).count();
        if subnet_count >= MAX_PEERS_PER_SUBNET {
            return false;
        }

        peers.insert(trimmed.to_string());
        kinds.insert(trimmed.to_string(), kind);
        true
    }

    pub fn record_misbehavior(&self, peer: &str, penalty: u32) -> bool {
        let mut scores = self.scores.lock().unwrap();
        let entry = scores.entry(peer.to_string()).or_insert(0);
        *entry = entry.saturating_add(penalty);
        *entry >= BAN_THRESHOLD
    }

    pub fn record_dial_failure(&self, peer: &str, now_utc: u64) -> u64 {
        let mut map = self.backoff.lock().unwrap();
        let entry = map.entry(peer.to_string()).or_default();
        entry.failures = entry.failures.saturating_add(1);
        let shift = (entry.failures - 1).min(20);
        let delay = BACKOFF_BASE_SECS
            .saturating_mul(1u64 << shift)
            .min(BACKOFF_MAX_SECS);
        entry.next_retry_unix = now_utc.saturating_add(delay);
        delay
    }

    pub fn record_dial_success(&self, peer: &str) {
        self.backoff.lock().unwrap().remove(peer);
    }

    pub fn can_dial(&self, peer: &str, now_utc: u64) -> bool {
        if *self.scores.lock().unwrap().get(peer).unwrap_or(&0) >= BAN_THRESHOLD {
            return false;
        }
        match self.backoff.lock().unwrap().get(peer) {
            Some(b) => now_utc >= b.next_retry_unix,
            None => true,
        }
    }

    /// Submit a block that may arrive out of order. Future blocks whose parent is
    /// missing are buffered in `orphans` and automatically drained once their parent connects.
    pub fn submit_block(
        &self,
        block: BlockV1,
        now_utc: u64,
        rx: &mut RandomXLight,
        mldsa: Option<&MlDsa65>,
    ) -> Result<usize, String> {
        let (tip_h, tip_hash) = {
            let c = self.chain.lock().unwrap();
            (c.height(), c.tip_hash())
        };
        if block.header.height > tip_h + 1 || block.header.prev_hash != tip_hash {
            if block.header.height > tip_h {
                self.orphans
                    .lock()
                    .unwrap()
                    .insert(block)
                    .map_err(|e| e.to_string())?;
                return Ok(0);
            }
            return Err("stale or conflicting block".to_string());
        }

        let mut connected = 0usize;
        let mut queue = vec![block];
        while let Some(b) = queue.pop() {
            let hash = {
                let mut c = self.chain.lock().unwrap();
                c.add_block(b.clone(), now_utc, rx, mldsa)
                    .map_err(|e| format!("rejected block: {e}"))?
            };
            self.store.append_block(&b)?;
            connected += 1;
            let children = self.orphans.lock().unwrap().take_children(&hash);
            queue.extend(children);
        }
        Ok(connected)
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

    /// Spawn a background TCP listener serving `Hello`, `Ping`, `GetHeaders`, `GetBlocks`,
    /// `GetCompactBlock`, `GetBlockTxns`, `GetPeers`, and `Tx`.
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

    /// Ask `peer_addr` for its known peers via `GetPeers` and admit valid non-banned addresses.
    pub fn discover_peers(&self, peer_addr: &str) -> Result<usize, String> {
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
            return Err("handshake mismatch".to_string());
        }

        write_frame(&mut stream, MsgType::GetPeers, &[])?;
        let (mt, payload) = read_frame(&mut stream)?;
        if mt != MsgType::Peers {
            self.record_misbehavior(peer_addr, 2);
            return Err("expected Peers response".to_string());
        }
        let list = decode_peers(&payload).map_err(|e| {
            self.record_misbehavior(peer_addr, 2);
            e.to_string()
        })?;
        let mut added = 0usize;
        for addr in list {
            if addr != peer_addr && self.add_peer_with_kind(&addr, PeerKind::Outbound) {
                added += 1;
            }
        }
        Ok(added)
    }

    /// Header-first Initial Block Download: fetches and validates PoW header chains
    /// before downloading full transaction-bearing blocks.
    pub fn sync_headers_first(
        &self,
        peer_addr: &str,
        now_utc: u64,
        rx: &mut RandomXLight,
        mldsa: Option<&MlDsa65>,
    ) -> Result<usize, String> {
        if !self.can_dial(peer_addr, now_utc) {
            return Err(format!("peer {peer_addr} is banned or backing off"));
        }
        let mut stream = TcpStream::connect(peer_addr).map_err(|e| {
            self.record_dial_failure(peer_addr, now_utc);
            format!("connect {peer_addr} failed: {e}")
        })?;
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
            return Err("handshake mismatch".to_string());
        }

        self.record_dial_success(peer_addr);
        self.add_peer_with_kind(peer_addr, PeerKind::Outbound);
        if remote.height <= local.height {
            return Ok(0);
        }

        let from_height = local.height + 1;
        write_frame(&mut stream, MsgType::GetHeaders, &from_height.to_le_bytes())?;
        let (ht, h_payload) = read_frame(&mut stream)?;
        if ht != MsgType::Headers {
            self.record_misbehavior(peer_addr, 2);
            return Err("expected Headers response".to_string());
        }
        let headers = decode_headers(&h_payload).map_err(|e| {
            self.record_misbehavior(peer_addr, 2);
            e.to_string()
        })?;
        {
            let c = self.chain.lock().unwrap();
            c.validate_header_chain(&headers, now_utc, rx).map_err(|e| {
                self.record_misbehavior(peer_addr, 3);
                format!("header-first IBD rejected header chain: {e}")
            })?;
        }
        if headers.is_empty() {
            return Ok(0);
        }

        // Headers verified — now fetch full blocks for the validated range.
        write_frame(&mut stream, MsgType::GetBlocks, &from_height.to_le_bytes())?;
        let mut synced = 0usize;
        for _ in 0..headers.len() {
            let (mt, payload) = read_frame(&mut stream)?;
            if mt != MsgType::Block {
                self.record_misbehavior(peer_addr, 2);
                return Err("expected Block frame during header-first sync".to_string());
            }
            let block: BlockV1 = decode_block_v1(&payload).map_err(|e| {
                self.record_misbehavior(peer_addr, 2);
                e.to_string()
            })?;
            synced += self.submit_block(block, now_utc, rx, mldsa)?;
        }
        Ok(synced)
    }

    /// Connect to `peer_addr`, verify `Hello` handshake, and sync missing blocks via `GetBlocks`.
    pub fn sync_from_peer(
        &self,
        peer_addr: &str,
        now_utc: u64,
        rx: &mut RandomXLight,
        mldsa: Option<&MlDsa65>,
    ) -> Result<usize, String> {
        if !self.can_dial(peer_addr, now_utc) {
            return Err(format!("peer {peer_addr} is banned or backing off"));
        }
        let mut stream = TcpStream::connect(peer_addr).map_err(|e| {
            self.record_dial_failure(peer_addr, now_utc);
            format!("connect {peer_addr} failed: {e}")
        })?;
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

        self.record_dial_success(peer_addr);
        self.add_peer_with_kind(peer_addr, PeerKind::Outbound);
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

    /// Fetch a single block via compact relay (`GetCompactBlock`/`CompactBlock`),
    /// reconstructing transactions from the local mempool and only fetching missing
    /// indices via `GetBlockTxns`/`BlockTxns`.
    /// Returns `(connected_blocks, fetched_missing_txns)`.
    pub fn fetch_compact_block(
        &self,
        peer_addr: &str,
        height: u64,
        now_utc: u64,
        rx: &mut RandomXLight,
        mldsa: Option<&MlDsa65>,
    ) -> Result<(usize, usize), String> {
        if !self.can_dial(peer_addr, now_utc) {
            return Err(format!("peer {peer_addr} is banned or backing off"));
        }
        let mut stream = TcpStream::connect(peer_addr).map_err(|e| {
            self.record_dial_failure(peer_addr, now_utc);
            format!("connect {peer_addr} failed: {e}")
        })?;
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
            return Err("handshake mismatch".to_string());
        }

        self.record_dial_success(peer_addr);
        self.add_peer_with_kind(peer_addr, PeerKind::Outbound);

        write_frame(&mut stream, MsgType::GetCompactBlock, &height.to_le_bytes())?;
        let (mt, payload) = read_frame(&mut stream)?;
        if mt != MsgType::CompactBlock {
            self.record_misbehavior(peer_addr, 2);
            return Err("expected CompactBlock response".to_string());
        }
        let cb = decode_compact_block(&payload).map_err(|e| {
            self.record_misbehavior(peer_addr, 2);
            e.to_string()
        })?;

        let (rebuilt_opt, missing) = {
            let c = self.chain.lock().unwrap();
            reconstruct_block_from_mempool(&cb, &c.mempool).map_err(|e| e.to_string())?
        };

        let (block, fetched_count) = if let Some(full) = rebuilt_opt {
            (full, 0usize)
        } else {
            let req = encode_get_block_txns(height, &missing).map_err(|e| e.to_string())?;
            write_frame(&mut stream, MsgType::GetBlockTxns, &req)?;
            let (t_mt, t_payload) = read_frame(&mut stream)?;
            if t_mt != MsgType::BlockTxns {
                self.record_misbehavior(peer_addr, 2);
                return Err("expected BlockTxns response".to_string());
            }
            let fetched = decode_block_txns(&t_payload).map_err(|e| {
                self.record_misbehavior(peer_addr, 2);
                e.to_string()
            })?;
            if fetched.len() != missing.len() {
                self.record_misbehavior(peer_addr, 2);
                return Err(format!(
                    "BlockTxns count mismatch: expected {}, got {}",
                    missing.len(),
                    fetched.len()
                ));
            }
            let mut full_txs: Vec<Option<TxV1>> = vec![None; 1 + cb.short_ids.len()];
            full_txs[0] = Some(cb.coinbase.clone());
            let bh = block_hash(&cb.header).map_err(|e| e.to_string())?;
            let mut by_short = HashMap::new();
            {
                let c = self.chain.lock().unwrap();
                for (tid, tx) in c.mempool.iter() {
                    by_short
                        .entry(short_tx_id(&bh, tid))
                        .or_insert_with(|| tx.clone());
                }
            }
            for (idx, sid) in cb.short_ids.iter().enumerate() {
                if let Some(tx) = by_short.get(sid) {
                    full_txs[1 + idx] = Some(tx.clone());
                }
            }
            for (idx, tx) in missing.iter().zip(fetched.into_iter()) {
                full_txs[1 + *idx as usize] = Some(tx);
            }
            let txs: Vec<TxV1> = full_txs
                .into_iter()
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| "incomplete compact block after BlockTxns".to_string())?;
            (
                BlockV1 {
                    header: cb.header,
                    txs,
                },
                missing.len(),
            )
        };

        let connected = self.submit_block(block, now_utc, rx, mldsa)?;
        Ok((connected, fetched_count))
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
            MsgType::GetHeaders => {
                if body.len() != 8 {
                    return Err("invalid GetHeaders length".to_string());
                }
                let from = u64::from_le_bytes(body[0..8].try_into().unwrap()) as usize;
                let headers: Vec<BlockHeaderV1> = {
                    let c = node.chain.lock().unwrap();
                    if from < c.blocks.len() {
                        c.blocks[from..]
                            .iter()
                            .take(MAX_HEADERS_PER_MSG)
                            .map(|b| b.header.clone())
                            .collect()
                    } else {
                        Vec::new()
                    }
                };
                let encoded = encode_headers(&headers).map_err(|e| e.to_string())?;
                write_frame(&mut stream, MsgType::Headers, &encoded)?;
            }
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
            MsgType::GetCompactBlock => {
                if body.len() != 8 {
                    return Err("invalid GetCompactBlock length".to_string());
                }
                let h = u64::from_le_bytes(body[0..8].try_into().unwrap()) as usize;
                let block = node.chain.lock().unwrap().blocks.get(h).cloned();
                let Some(block) = block else {
                    return Err(format!("unknown compact block height {h}"));
                };
                let cb = build_compact_block(&block).map_err(|e| e.to_string())?;
                let encoded = encode_compact_block(&cb).map_err(|e| e.to_string())?;
                write_frame(&mut stream, MsgType::CompactBlock, &encoded)?;
            }
            MsgType::GetBlockTxns => {
                let (height, indices) = decode_get_block_txns(&body).map_err(|e| e.to_string())?;
                let h = height as usize;
                let txs: Vec<TxV1> = {
                    let c = node.chain.lock().unwrap();
                    let Some(block) = c.blocks.get(h) else {
                        return Err(format!("unknown block height {h} for GetBlockTxns"));
                    };
                    let mut out = Vec::with_capacity(indices.len());
                    for idx in indices {
                        let Some(tx) = block.txs.get(1 + idx as usize) else {
                            return Err(format!("invalid tx index {idx} at height {h}"));
                        };
                        out.push(tx.clone());
                    }
                    out
                };
                let encoded = encode_block_txns(&txs).map_err(|e| e.to_string())?;
                write_frame(&mut stream, MsgType::BlockTxns, &encoded)?;
            }
            MsgType::GetPeers => {
                let peers: Vec<String> = node.peers.lock().unwrap().iter().cloned().collect();
                write_frame(&mut stream, MsgType::Peers, &encode_peers(&peers))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::TESTNET_HALVING_INTERVAL;

    fn dummy_node() -> P2pNode {
        let dir = std::env::temp_dir().join(format!(
            "chronocoin_p2p_unit_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = BlockStore::open(&dir).unwrap();
        let chain = ChainState::testnet(TESTNET_HALVING_INTERVAL, 2);
        P2pNode::new(chain, store)
    }

    #[test]
    fn subnet_key_buckets_ipv4_16_and_ipv6_32() {
        assert_eq!(subnet_key("203.0.113.10:9001"), "203.0");
        assert_eq!(subnet_key("203.0.250.99:9002"), "203.0");
        assert_eq!(subnet_key("198.51.100.1:9000"), "198.51");
        assert_eq!(subnet_key("[2001:db8:abcd::1]:9000"), "2001:db8");
    }

    #[test]
    fn peers_codec_roundtrip_and_strict_bounds() {
        let list = vec!["198.51.100.1:9000".to_string(), "203.0.113.2:9001".to_string()];
        let enc = encode_peers(&list);
        assert_eq!(decode_peers(&enc).unwrap(), list);

        let mut trailing = enc.clone();
        trailing.push(0x00);
        assert_eq!(decode_peers(&trailing), Err(WireError::TrailingBytes("peers")));

        let too_many = ((MAX_GOSSIP_PEERS as u32) + 1).to_le_bytes();
        assert!(matches!(
            decode_peers(&too_many),
            Err(WireError::LengthExceeded { field: "peers_count", .. })
        ));
    }

    #[test]
    fn headers_codec_roundtrip_and_strict_bounds() {
        let node = dummy_node();
        let h = node.chain.lock().unwrap().blocks[0].header.clone();
        let enc = encode_headers(&[h.clone()]).unwrap();
        assert_eq!(decode_headers(&enc).unwrap(), vec![h]);

        let mut trailing = enc;
        trailing.push(0x00);
        assert_eq!(decode_headers(&trailing), Err(WireError::TrailingBytes("headers")));

        let too_many = ((MAX_HEADERS_PER_MSG as u32) + 1).to_le_bytes();
        assert!(matches!(
            decode_headers(&too_many),
            Err(WireError::LengthExceeded { field: "headers_count", .. })
        ));
    }

    #[test]
    fn enforces_subnet_cap_directional_cap_and_backoff() {
        let node = dummy_node();
        for i in 1..=4 {
            assert!(node.add_peer_with_kind(&format!("198.51.100.{i}:9000"), PeerKind::Outbound));
        }
        assert!(!node.add_peer_with_kind("198.51.100.5:9000", PeerKind::Outbound));

        for i in 1..=4 {
            assert!(node.add_peer_with_kind(&format!("203.0.113.{i}:9000"), PeerKind::Outbound));
        }
        assert!(!node.add_peer_with_kind("192.0.2.1:9000", PeerKind::Outbound));

        let d1 = node.record_dial_failure("192.0.2.9:9000", 1_000);
        let d2 = node.record_dial_failure("192.0.2.9:9000", 1_000);
        assert_eq!(d1, BACKOFF_BASE_SECS);
        assert_eq!(d2, BACKOFF_BASE_SECS * 2);
        assert!(!node.can_dial("192.0.2.9:9000", 1_001));
        assert!(node.can_dial("192.0.2.9:9000", 1_000 + d2));

        node.record_dial_success("192.0.2.9:9000");
        assert!(node.can_dial("192.0.2.9:9000", 1_000));
    }

    #[test]
    fn block_txns_codec_roundtrip_and_strict_bounds() {
        let req = encode_get_block_txns(42, &[0, 3, 9]).unwrap();
        assert_eq!(decode_get_block_txns(&req).unwrap(), (42, vec![0, 3, 9]));

        let mut bad = req.clone();
        bad.push(0x00);
        assert_eq!(
            decode_get_block_txns(&bad),
            Err(WireError::TrailingBytes("get_block_txns"))
        );

        let node = dummy_node();
        let coinbase = node.chain.lock().unwrap().blocks[0].txs[0].clone();
        let enc = encode_block_txns(&[coinbase.clone()]).unwrap();
        assert_eq!(decode_block_txns(&enc).unwrap(), vec![coinbase]);

        let mut bad_txns = enc;
        bad_txns.push(0xff);
        assert_eq!(
            decode_block_txns(&bad_txns),
            Err(WireError::TrailingBytes("block_txns"))
        );
    }

    #[test]
    fn dns_seed_resolver_handles_numeric_and_invalid_entries() {
        let resolved = resolve_dns_seeds(&[
            "198.51.100.1:9000",
            "198.51.100.1:9000", // duplicate collapsed
            "[2001:db8::1]:9000",
            "0.0.0.0:9000",       // unspecified dropped
            "224.0.0.1:9000",     // multicast dropped
            "",                   // empty dropped
            "not-a-valid-seed",   // missing port dropped
        ]);
        assert_eq!(
            resolved,
            vec!["198.51.100.1:9000".to_string(), "[2001:db8::1]:9000".to_string()]
        );

        let node = dummy_node();
        let added = node.bootstrap_from_dns_seeds(&["198.51.100.2:9000", "[2001:db8::2]:9000"]);
        assert_eq!(added, 2);
        assert!(node.peers.lock().unwrap().contains("198.51.100.2:9000"));
        assert!(node.peers.lock().unwrap().contains("[2001:db8::2]:9000"));
    }
}
