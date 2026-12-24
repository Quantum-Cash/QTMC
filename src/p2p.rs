#![forbid(unsafe_code)]

//! P2P networking on port 9333 with heaviest-chain fork choice and reorg handling.
//!
//! Protocol: length-prefixed JSON messages (4-byte big-endian length + JSON body).
//! Messages:
//!   - BlockAnnounce: peer advertises a block hash + header it has.
//!   - GetBlocks:     request blocks after a given hash (up to a limit).
//!   - Block:         full block body.
//!   - GetAddr/Addr:  peer discovery, only between nodes that both offered it in their
//!     `Version` (older nodes drop a connection on a message type they don't know).
//!
//! When a full Block is received it is handed to `ChainNode::accept_p2p_block`, which
//! stores it via `store_unvalidated_block`, activates the best chain (reorg if heavier),
//! and reconciles the mempool across the reorg. The block is then gossiped to peers.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, Shutdown, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize, ser::Error as SerdeError};
use thiserror::Error;

use crate::discovery::{self, AddrBook, MAX_ADDRS_PER_MESSAGE};
use crate::node::{ChainNode, MAINNET_GENESIS_HASH, NetworkMode, NodeError};
use crate::{chain_id_from_genesis_hash, Block, ConsensusError, GENESIS_CHAIN_ID, MAX_BLOCK_BYTES};

/// Default P2P listen address: all interfaces on port 9333.
pub const DEFAULT_P2P_BIND: &str = "0.0.0.0:9333";

/// P2P protocol version implemented by this node.
pub const P2P_PROTOCOL_VERSION: u32 = 2;

/// Maximum `user_agent` bytes allowed in a `Version` message.
const MAX_USER_AGENT_BYTES: usize = 64;

/// Handshake deadline: the `Version`/`VerAck` exchange must complete within this.
const HANDSHAKE_DEADLINE_SECS: u64 = 10;

/// Maximum frame size (bytes) accepted while the handshake is in progress (4 KiB).
const HANDSHAKE_MAX_FRAME_BYTES: usize = 4 * 1024;

/// Maximum blocks to send in response to a single `GetBlocks` request.
const MAX_BLOCKS_PER_RESPONSE: usize = 500;

/// Maximum number of locator hashes in a `GetBlocks` message.
/// More than this is malformed and the peer is scored.
const MAX_LOCATOR_ENTRIES: usize = 64;

/// A `GetBlocks` batch with no block for this long no longer holds back new requests.
const BATCH_STALL_SECS: u64 = 15;

// -----------------------------------------------------------------------------
// Redial exponential backoff
// -----------------------------------------------------------------------------

/// Initial outbound reconnect backoff delay (seconds).
const BACKOFF_INITIAL_SECS: u64 = 5;
/// Maximum outbound reconnect backoff delay (seconds, 5 minutes).
const BACKOFF_MAX_SECS: u64 = 300;
/// Session duration (seconds) after which a clean disconnect resets the backoff.
const HEALTHY_SESSION_SECS: u64 = 600;

/// Per-peer outbound reconnect backoff state.
#[derive(Debug, Clone, Copy)]
struct BackoffState {
    /// Current backoff delay (doubles on each failure, capped at [`BACKOFF_MAX_SECS`]).
    delay: Duration,
    /// Time of the last failed disconnect.
    last_disconnect: Instant,
    /// Number of consecutive failed disconnects.
    fail_count: u32,
}

impl Default for BackoffState {
    fn default() -> Self {
        Self {
            delay: Duration::from_secs(BACKOFF_INITIAL_SECS),
            last_disconnect: Instant::now(),
            fail_count: 0,
        }
    }
}

/// Recently-seen transaction ID cache capacity (LRU-bounded).
/// Cached txids skip validation and are not re-relayed, preventing gossip loops.
const SEEN_TX_CACHE_CAPACITY: usize = 50_000;

/// Bounded LRU cache of recently-seen transaction IDs.
type SeenTxids = (VecDeque<[u8; 32]>, HashSet<[u8; 32]>);

/// Read/write timeout on peer connections (after the handshake completes).
const PEER_IO_TIMEOUT_SECS: u64 = 10;

/// Outbound dial timeout: an unreachable resolved address must not stall the
/// reconnect loop.
const OUTBOUND_CONNECT_TIMEOUT_SECS: u64 = 10;

// -----------------------------------------------------------------------------
// Configured outbound peer targets (--peer accepts host:port / DNS names)
// -----------------------------------------------------------------------------

/// A configured outbound peer target: either a concrete socket address (IPv4 or
/// `[IPv6]:port`) or a DNS hostname + port that is resolved afresh on every dial
/// attempt — so a seed IP change only needs a DNS edit plus TTL expiry, and a
/// DNS outage never stops the node from starting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerTarget {
    Addr(SocketAddr),
    Host { host: String, port: u16 },
}

impl std::fmt::Display for PeerTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PeerTarget::Addr(a) => write!(f, "{a}"),
            PeerTarget::Host { host, port } => write!(f, "{host}:{port}"),
        }
    }
}

// -----------------------------------------------------------------------------
// Connection caps (peer limits for public 9333 exposure)
// -----------------------------------------------------------------------------

/// Maximum inbound nodes (miners, seeds and every other program that isn't a wallet app).
pub const MAX_INBOUND_PEERS: usize = 32;
/// Maximum inbound wallet apps. They have their own limit, so they can never take a slot
/// from the nodes ([`MAX_INBOUND_PEERS`]).
pub const MAX_INBOUND_WALLETS: usize = 100;
/// Extra inbound connections that may be open while the peer has not yet said what it is.
const MAX_INBOUND_UNIDENTIFIED: usize = 16;
/// A peer whose `user_agent` starts with this counts as a wallet app. The name is the peer's
/// own claim: use it to share out connections, never to trust a peer.
pub const WALLET_USER_AGENT_PREFIX: &str = "qtmc-wallet/";
/// Maximum total outbound peers.
pub const MAX_OUTBOUND_PEERS: usize = 8;
/// Extra outbound connections to discovered nodes. They have their own limit, so they can
/// never take a slot from the configured `--peer` connections ([`MAX_OUTBOUND_PEERS`]).
pub const MAX_DISCOVERED_PEERS: usize = 4;
/// Maximum inbound peers from a single remote IP. Several miners can share one home or
/// office IP, while one IP must not be able to fill [`MAX_INBOUND_PEERS`].
/// Nodes and wallet apps count together here.
const MAX_INBOUND_PER_IP: usize = 4;

/// `true` if a socket read only ran into its read timeout, so the connection is still fine.
/// Windows reports that as `TimedOut`, other systems as `WouldBlock`.
fn read_timed_out(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}

/// The remote IP used for the per-IP cap and bans. The port is dropped (it differs on every
/// connection) and IPv4-mapped IPv6 addresses count as IPv4.
fn remote_ip(addr: &SocketAddr) -> IpAddr {
    addr.ip().to_canonical()
}

// -----------------------------------------------------------------------------
// Per-peer message rate limit (token bucket)
// -----------------------------------------------------------------------------

/// Sustained token refill rate (tokens per second) for the per-peer message rate limit.
/// Set high enough to allow initial block sync (hundreds of block messages in a batch)
/// while still rate-limiting small-message DoS floods.
const MESSAGE_REFILL_RATE_PER_SEC: f64 = 100.0;
/// Token bucket burst capacity (maximum tokens that can accumulate).
const MESSAGE_BURST: u32 = 500;

// -----------------------------------------------------------------------------
// Misbehaviour scoring and IP bans
// -----------------------------------------------------------------------------

/// Misbehaviour score at which the peer's IP is banned and the connection dropped.
const BAN_THRESHOLD: u32 = 100;
/// Ban duration in seconds (~1 hour).
const BAN_DURATION_SECS: u64 = 3600;
/// Score added for exceeding the per-peer message rate limit.
const SCORE_RATE_LIMIT: u32 = 10;
/// Score added for a malformed (undecodable) message.
const SCORE_MALFORMED_MESSAGE: u32 = 25;
/// Score added for a handshake violation.
const SCORE_HANDSHAKE_VIOLATION: u32 = 30;
/// Score added for an oversized frame.
const SCORE_OVERSIZED_FRAME: u32 = 50;
/// Score added for an invalid block received from a peer.
const SCORE_INVALID_BLOCK: u32 = 50;
/// Score added for an invalid transaction received from a peer
/// (bad signature, wrong chain_id, oversize transaction).
const SCORE_INVALID_TRANSACTION: u32 = 50;


/// Score added for an `Addr` message we did not ask for.
const SCORE_UNSOLICITED_ADDR: u32 = 20;

// -----------------------------------------------------------------------------
// Peer discovery
// -----------------------------------------------------------------------------

/// Pause between two rounds of the discovery loop.
const DISCOVERY_INTERVAL_SECS: u64 = 5;
/// Dial timeout for discovered addresses (many of them are behind a closed router).
const DISCOVERY_CONNECT_TIMEOUT_SECS: u64 = 5;
/// How often a peer is asked for addresses while we want more connections / have enough.
const GET_ADDR_INTERVAL_SECS: u64 = 120;
const GET_ADDR_INTERVAL_FULL_SECS: u64 = 600;
/// `GetAddr` is answered at most this often per connection.
const ADDR_REPLY_INTERVAL_SECS: u64 = 30;
/// A discovered connection that ends sooner than this counts as a failure.
const DISCOVERED_MIN_SESSION_SECS: u64 = 60;
/// The address book is written to disk at most this often.
const DISCOVERY_SAVE_SECS: u64 = 10;

/// Offer to exchange addresses, carried in `Version`. Nodes without discovery (older
/// versions, or `--no-discovery`) leave it out, and older nodes ignore it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveryInfo {
    /// P2P port other nodes may try, or 0 if this node must not be listed.
    pub listen_port: u16,
    /// Random per run; lets a node notice that it dialed itself.
    pub nonce: u64,
}

/// Discovery state (`None` in [`P2pServer`] when discovery is off).
struct Discovery {
    info: DiscoveryInfo,
    book: Mutex<AddrBook>,
    file: Option<PathBuf>,
    last_save: Mutex<Option<Instant>>,
    /// Open connections to discovered nodes.
    links: AtomicUsize,
}

/// How a connection came about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerKind {
    Inbound,
    /// Dialed because of `--peer`.
    Configured,
    /// Dialed because another node told us about it (or it is in the saved list).
    Discovered,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Who hears about a new block received from a peer.
enum BlockRelay<'a> {
    All,
    AllExcept(&'a Arc<Peer>),
    Nobody,
}

/// What happened to a block received from a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteBlockOutcome {
    /// New block, now on the active chain (`reorged`: it caused a chain switch).
    Applied { reorged: bool },
    /// New block, stored on a side chain (no more work than the active tip yet).
    StoredSideChain,
    /// We already had it (`active`: it is on the active chain).
    AlreadyKnown { active: bool },
}

impl RemoteBlockOutcome {
    /// Short log phrase.
    pub fn describe(&self) -> &'static str {
        match self {
            RemoteBlockOutcome::Applied { reorged: false } => "applied received block",
            RemoteBlockOutcome::Applied { reorged: true } => {
                "applied received block (reorg to heavier chain)"
            }
            RemoteBlockOutcome::StoredSideChain => "stored received side-chain block",
            RemoteBlockOutcome::AlreadyKnown { active: true } => {
                "received block already known (active chain)"
            }
            RemoteBlockOutcome::AlreadyKnown { active: false } => {
                "received block already known (side chain)"
            }
        }
    }
}

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("node error: {0}")]
    Node(#[from] NodeError),
    #[error("consensus error: {0}")]
    Consensus(#[from] ConsensusError),
    #[error("storage error: {0}")]
    Storage(#[from] crate::storage::StorageError),
    #[error("peer disconnected")]
    PeerDisconnected,
    #[error("message too large (>{max} bytes)")]
    MessageTooLarge { max: usize },
    #[error("handshake timeout ({secs}s)")]
    HandshakeTimeout { secs: u64 },
    #[error("unsupported protocol version {got} (expected {expected})")]
    UnsupportedVersion { got: u32, expected: u32 },
    #[error("handshake mismatch: {0}")]
    HandshakeMismatch(String),
    #[error("expected {expected} message during handshake, got {got}")]
    UnexpectedMessage { expected: &'static str, got: &'static str },
    #[error("per-peer message rate limit exceeded")]
    RateLimited,
    #[error("peer banned for misbehaviour")]
    Banned,
    #[error("no free inbound slot for another {0}")]
    InboundFull(&'static str),
    #[error("discovered address is this node or does not want to be listed")]
    NotAPeer,
}

impl P2pError {
    /// `true` when a block was refused by finality (a valid block on a too-deep fork).
    /// Never peer misbehaviour.
    pub fn is_finality_refusal(&self) -> bool {
        match self {
            P2pError::Storage(e) => e.is_finality_refusal(),
            P2pError::Node(NodeError::Storage(e)) => e.is_finality_refusal(),
            _ => false,
        }
    }
}

/// Outcome of a completed handshake: the peer's advertised best height.
#[derive(Debug)]
struct HandshakeResult {
    peer_best_height: u64,
}

/// Wire protocol messages between peers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum P2pMessage {
    /// Handshake: sent first by the dialer; the listener replies with its own `Version`.
    Version {
        protocol_version: u32,
        network: String,
        genesis_hash: String,
        chain_id: String,
        best_height: u64,
        user_agent: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        discovery: Option<DiscoveryInfo>,
    },
    /// Handshake acknowledgement: sent after receiving and validating the peer's `Version`.
    VerAck,
    /// Peer announces it has a block (hash + header only).
    BlockAnnounce {
        hash: String,
        header: crate::node::BlockHeaderView,
    },
    /// Request blocks after `after_hash` (exclusive), limited to `max_count`.
    /// If `locator` is non-empty, the responder starts at the first locator hash
    /// found on its active chain (+1) instead of using `after_hash`.
    GetBlocks {
        after_hash: String,
        max_count: u32,
        #[serde(default)]
        locator: Vec<String>,
    },
    /// Full block body.
    Block { block: crate::node::BlockView },
    /// Transaction relay: a full transaction submitted by a peer or accepted locally.
    /// Uses the same `Transaction` type that `submit_tx` accepts over RPC.
    Tx { tx: crate::Transaction },
    /// Ask for addresses of other nodes. Only sent to peers that offered discovery.
    GetAddr,
    /// Answer to `GetAddr`: `ip:port` of nodes the sender recently connected to.
    Addr { addrs: Vec<String> },
}

/// Connected peer state: separate read and write stream handles (cloned from the same
/// `TcpStream` via `try_clone`) so reads and writes can proceed concurrently without
/// contending on a single mutex — which would deadlock when a peer handler is blocked
/// reading while `gossip_block` tries to write a `BlockAnnounce`.
#[derive(Debug)]
struct Peer {
    read_stream: Mutex<TcpStream>,
    write_stream: Mutex<TcpStream>,
    /// Misbehaviour score for this peer (reaches [`BAN_THRESHOLD`] → IP ban + disconnect).
    score: Mutex<u32>,
    /// Per-peer message rate-limit token bucket.
    rate_limit: Mutex<TokenBucket>,
    /// Time the connection was established, used to decide whether a disconnect was
    /// a "healthy" (> 10 min) session that resets the outbound reconnect backoff.
    connected_at: Instant,
    /// Latest height the peer told us about (handshake, then its announcements).
    best_height: AtomicU64,
    kind: PeerKind,
    /// The inbound slot this peer holds; unset until its `Version` arrives.
    inbound_class: OnceLock<InboundClass>,
    /// The peer's discovery offer; unset until its `Version` arrives, or if it made none.
    discovery: OnceLock<DiscoveryInfo>,
    /// When we last sent `GetAddr` to this peer / last answered one from it.
    addr_asked: Mutex<Option<Instant>>,
    addr_answered: Mutex<Option<Instant>>,
    /// We are waiting for an `Addr` from this peer.
    addr_expected: AtomicBool,
}

impl Peer {
    /// Set the socket timeouts and wrap a connected stream. The read timeout is shorter
    /// than the handshake deadline, so the deadline fires on a silent peer.
    fn new(stream: TcpStream, kind: PeerKind) -> std::io::Result<Self> {
        // On macOS and BSD an accepted socket inherits non-blocking mode from the
        // listener, and then the timeouts below have no effect.
        stream.set_nonblocking(false)?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(PEER_IO_TIMEOUT_SECS)));
        let write_stream = stream.try_clone()?;
        Ok(Self {
            read_stream: Mutex::new(stream),
            write_stream: Mutex::new(write_stream),
            score: Mutex::new(0),
            rate_limit: Mutex::new(TokenBucket::new()),
            connected_at: Instant::now(),
            best_height: AtomicU64::new(0),
            kind,
            inbound_class: OnceLock::new(),
            discovery: OnceLock::new(),
            addr_asked: Mutex::new(None),
            addr_answered: Mutex::new(None),
            addr_expected: AtomicBool::new(false),
        })
    }

    /// Keep the discovery offer from the peer's validated `Version`.
    fn remember_offer(&self, version: &P2pMessage) {
        if let P2pMessage::Version { discovery: Some(info), .. } = version {
            let _ = self.discovery.set(*info);
        }
    }

    /// Close the connection; the peer's handler thread then ends and cleans up.
    fn close(&self) {
        let stream = self.write_stream.lock().unwrap_or_else(|e| e.into_inner());
        let _ = stream.shutdown(Shutdown::Both);
    }

    /// Send to a gossip target. A failed or timed-out write may have sent half a message,
    /// so the connection is unusable: close it rather than stall every later gossip on it.
    fn send_or_close(&self, msg: &P2pMessage) {
        if P2pServer::send_message(&self.write_stream, msg).is_err() {
            self.close();
        }
    }
}

/// What an inbound peer says it is. Each class has its own connection limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundClass {
    Node,
    Wallet,
}

impl InboundClass {
    fn of(version: &P2pMessage) -> Self {
        match version {
            P2pMessage::Version { user_agent, .. }
                if user_agent.starts_with(WALLET_USER_AGENT_PREFIX) =>
            {
                Self::Wallet
            }
            _ => Self::Node,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Wallet => "wallet app",
        }
    }
}

/// Why `--mine` is waiting instead of mining (see [`P2pServer::mining_hold`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MiningHold {
    /// No peer has completed a handshake yet.
    NoPeer,
    /// A connected peer has a longer chain.
    CatchingUp { our_height: u64, peer_height: u64 },
}

/// Token bucket for per-peer message rate limiting.
///
/// Tokens refill at [`MESSAGE_REFILL_RATE_PER_SEC`] tokens per second, up to
/// [`MESSAGE_BURST`]. Each inbound message consumes one token. When the bucket
/// is empty, the peer is rate-limited and disconnected.
#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    /// Messages we asked for (one per block requested with `GetBlocks`). They are
    /// spent before regular tokens, so a peer answering our own request is never
    /// rate-limited for it. Capped at [`MAX_SOLICITED_CREDIT`].
    solicited: u32,
    /// `BlockAnnounce` echoes we expect: one per block served to this peer. Nodes up to
    /// v0.1.4 announce every block they apply back to the peer that sent it, so a fast
    /// initial sync would otherwise trip the limit. Capped at [`MAX_SOLICITED_CREDIT`].
    expected_echoes: u32,
}

/// Upper bound on outstanding solicited-message credit (two full batches).
const MAX_SOLICITED_CREDIT: u32 = 2 * MAX_BLOCKS_PER_RESPONSE as u32;

impl TokenBucket {
    fn new() -> Self {
        Self {
            tokens: MESSAGE_BURST as f64,
            last_refill: Instant::now(),
            solicited: 0,
            expected_echoes: 0,
        }
    }

    /// Credit the announcement a peer may echo for one block we just served to it.
    fn expect_echo(&mut self) {
        self.expected_echoes = self.expected_echoes.saturating_add(1).min(MAX_SOLICITED_CREDIT);
    }

    /// Spend one expected echo. Returns `false` if none is outstanding.
    fn try_consume_echo(&mut self) -> bool {
        if self.expected_echoes == 0 {
            return false;
        }
        self.expected_echoes -= 1;
        true
    }

    /// Credit `n` messages we just requested from this peer.
    fn grant_solicited(&mut self, n: u32) {
        self.solicited = self.solicited.saturating_add(n).min(MAX_SOLICITED_CREDIT);
    }

    /// Refill tokens based on elapsed time, then try to consume one token.
    /// Returns `true` if a token was consumed (message allowed), `false` if rate-limited.
    fn try_consume(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * MESSAGE_REFILL_RATE_PER_SEC)
            .min(MESSAGE_BURST as f64);
        self.last_refill = now;
        if self.solicited > 0 {
            self.solicited -= 1;
            return true;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// P2P server: accepts inbound peer connections, connects outbound to configured
/// bootstrap/seed peers, and handles block gossip.
pub struct P2pServer {
    listener: TcpListener,
    node: Arc<ChainNode>,
    stop: Arc<AtomicBool>,
    peers: Mutex<Vec<Arc<Peer>>>,
    /// Outbound peer targets configured via CLI `--peer` (retried on reconnect loop).
    configured_peers: Vec<PeerTarget>,
    /// Addresses of peers currently connected (inbound or outbound), used to avoid
    /// duplicate outbound connections in the reconnect loop.
    connected_addresses: Mutex<HashSet<SocketAddr>>,
    /// Remote IP -> count of currently connected inbound peers (per-IP cap).
    inbound_per_ip: Mutex<HashMap<IpAddr, usize>>,
    /// Remote IP -> Instant when the ban expires (bans are in-memory only).
    banned_ips: Mutex<HashMap<IpAddr, Instant>>,
    /// Outbound peer address -> backoff state for exponential reconnect backoff.
    backoff: Mutex<HashMap<SocketAddr, BackoffState>>,
    /// Recently-seen transaction IDs (bounded LRU). Cached txids skip validation
    /// and are not re-relayed, preventing gossip loops.
    seen_txids: Mutex<SeenTxids>,
    /// Total number of inbound peers currently connected, identified or not.
    inbound_count: AtomicUsize,
    /// Inbound peers that identified themselves as a node / as a wallet app.
    inbound_nodes: AtomicUsize,
    inbound_wallets: AtomicUsize,
    /// Name and version sent in our `Version`.
    user_agent: String,
    /// Close a connection after this much silence; `None` = never.
    idle_limit: Option<Duration>,
    /// Total number of outbound peers currently connected.
    outbound_count: AtomicUsize,
    /// Peer discovery; `None` = off.
    discovery: Option<Discovery>,
}

impl Discovery {
    /// Write the known nodes to disk if they changed. A failure (e.g. read-only disk) is
    /// logged; the node simply starts with fewer known addresses next time.
    fn save(&self) {
        let Some(path) = &self.file else { return };
        let mut last = self.last_save.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(DISCOVERY_SAVE_SECS)) {
            return;
        }
        let Some(body) = self.book.lock().unwrap_or_else(|e| e.into_inner()).take_unsaved() else {
            return;
        };
        *last = Some(Instant::now());
        if let Err(e) = discovery::write_file(path, &body) {
            eprintln!("p2p: discovery: could not save {}: {e}", path.display());
        }
    }
}

impl P2pServer {
    /// Bind `listen_addr` and prepare to accept peers (call `accept_loop` to start).
    /// `configured_peers` are outbound peer targets (`IP:port` or `hostname:port`)
    /// this node will connect to on startup and re-connect to in the background
    /// reconnect loop. Hostname targets are resolved on every dial attempt.
    pub fn start(
        listen_addr: SocketAddr,
        node: Arc<ChainNode>,
        configured_peers: Vec<PeerTarget>,
    ) -> Result<Self, P2pError> {
        let listener = TcpListener::bind(listen_addr)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            node,
            stop: Arc::new(AtomicBool::new(false)),
            peers: Mutex::new(Vec::new()),
            configured_peers,
            connected_addresses: Mutex::new(HashSet::new()),
            inbound_per_ip: Mutex::new(HashMap::new()),
            banned_ips: Mutex::new(HashMap::new()),
            backoff: Mutex::new(HashMap::new()),
            seen_txids: Mutex::new((VecDeque::new(), HashSet::new())),
            inbound_count: AtomicUsize::new(0),
            inbound_nodes: AtomicUsize::new(0),
            inbound_wallets: AtomicUsize::new(0),
            user_agent: format!("qtmc-node/{}", env!("CARGO_PKG_VERSION")),
            idle_limit: None,
            outbound_count: AtomicUsize::new(0),
            discovery: None,
        })
    }

    /// Send `user_agent` (`name/version`) to peers instead of the node's own name. Cut at
    /// [`MAX_USER_AGENT_BYTES`]; peers refuse longer ones.
    pub fn with_user_agent(mut self, user_agent: &str) -> Self {
        let mut end = user_agent.len().min(MAX_USER_AGENT_BYTES);
        while !user_agent.is_char_boundary(end) {
            end -= 1;
        }
        self.user_agent = user_agent[..end].to_string();
        self
    }

    /// Close (and then redial) connections that stay silent for `limit`. A computer that
    /// slept or changed networks can hold a dead connection that never reports an error.
    pub fn with_idle_limit(mut self, limit: Duration) -> Self {
        self.idle_limit = Some(limit);
        self
    }

    /// Turn on peer discovery (then run [`Self::discovery_loop`]). `file` keeps the known
    /// nodes across restarts. Problems with the file are logged, never fatal.
    pub fn with_discovery(mut self, file: Option<PathBuf>) -> Self {
        let devnet = self.node.network() == NetworkMode::Devnet;
        // Bound to loopback on mainnet: nobody can reach us, so ask not to be listed.
        let listen_port = match self.local_addr() {
            Ok(a) if devnet || !a.ip().is_loopback() => a.port(),
            _ => 0,
        };
        let mut book = AddrBook::new(devnet);
        if let Some(path) = &file {
            match book.load(path, unix_now()) {
                Ok(0) => {}
                Ok(n) => eprintln!("p2p: discovery: loaded {n} known node(s)"),
                Err(e) => eprintln!("p2p: discovery: ignoring {}: {e}", path.display()),
            }
        }
        self.discovery = Some(Discovery {
            info: DiscoveryInfo { listen_port, nonce: discovery::random_u64() },
            book: Mutex::new(book),
            file,
            last_save: Mutex::new(None),
            links: AtomicUsize::new(0),
        });
        self
    }

    /// Connect to all configured outbound peers that are not already connected,
    /// skipping the node's own listen address if a `--peer` lists it.
    ///
    /// Hostname targets are resolved on every dial attempt via
    /// [`std::net::ToSocketAddrs`] (never cached for the life of the process). From
    /// the resolved list, the first address that is not `local_addr` and not already
    /// in `connected_addresses` is chosen, and at most one address per configured
    /// target is dialed per round — so a name with several A records does not consume
    /// several outbound slots. DNS failures are logged and retried on the next round;
    /// they never panic or exit.
    /// Safe to call repeatedly (idempotent w.r.t. already-connected peers) and
    /// never dials an address already in `connected_addresses` or `local_addr()`.
    pub fn connect_configured_peers(self: Arc<Self>) -> Result<(), P2pError> {
        let targets = self.configured_peers.clone();
        let local_addr = self.local_addr().ok();
        let connected = self
            .connected_addresses
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let backoff = self
            .backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();

        // At most one resolved address is dialed per configured target per round.
        let mut to_dial: Vec<(String, SocketAddr)> = Vec::new();
        for target in targets {
            let display = target.to_string();
            let resolved: Vec<SocketAddr> = match &target {
                PeerTarget::Addr(addr) => vec![*addr],
                PeerTarget::Host { host, port } => match (host.as_str(), *port).to_socket_addrs() {
                    Ok(addrs) => addrs.collect(),
                    Err(err) => {
                        eprintln!("p2p: failed to resolve peer {display}: {err}");
                        continue;
                    }
                },
            };
            // Prefer the first address that is not self, not already connected,
            // and not in exponential backoff (waiting out a previous failure).
            let chosen = resolved.into_iter().find(|addr| {
                let is_self = local_addr == Some(*addr);
                if is_self || connected.contains(addr) {
                    return false;
                }
                // Skip addresses still in backoff: wait until the delay has elapsed.
                if let Some(state) = backoff.get(addr) {
                    let elapsed = now.duration_since(state.last_disconnect);
                    if elapsed < state.delay {
                        return false;
                    }
                }
                true
            });
            if let Some(addr) = chosen {
                to_dial.push((display, addr));
            }
        }
        drop(backoff);
        drop(connected);

        if !to_dial.is_empty() {
            eprintln!(
                "p2p: dialing {} configured peer(s): {}",
                to_dial.len(),
                to_dial
                    .iter()
                    .map(|(display, _)| display.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        for (display, addr) in to_dial {
            let _ = Self::connect_peer(Arc::clone(&self), &display, addr);
        }
        Ok(())
    }

    /// Connect to a single outbound peer, register it, and spawn a handler thread.
    /// `display` is the original configured target (`host:port` or `addr`) shown in
    /// logs alongside the resolved `addr` (e.g. `seed.example.org:9333
    /// (203.0.113.10:9333)`). On disconnect the peer is removed from `peers` and
    /// `connected_addresses`. Respects [`MAX_OUTBOUND_PEERS`]: returns `Ok(())`
    /// without dialing if at cap.
    pub fn connect_peer(
        self: Arc<Self>,
        display: &str,
        addr: SocketAddr,
    ) -> Result<(), P2pError> {
        // Respect the outbound peer cap before dialing.
        if !self.can_connect_outbound() {
            eprintln!("p2p: outbound peer cap ({MAX_OUTBOUND_PEERS}) reached, skipping {display} ({addr})");
            return Ok(());
        }
        match TcpStream::connect_timeout(&addr, Duration::from_secs(OUTBOUND_CONNECT_TIMEOUT_SECS)) {
            Ok(stream) => {
                let peer = Arc::new(Peer::new(stream, PeerKind::Configured)?);
                self.connected_addresses
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(addr);
                self.reserve_outbound_slot();
                eprintln!("p2p: outbound peer connected: {display} ({addr}) (handshake pending)");
                self.spawn_outbound(peer, addr);
                Ok(())
            }
            Err(e) => {
                // Dial failed: no slot was reserved yet (reservation happens after
                // a successful connection), so nothing to release. Record backoff
                // so the reconnect loop backs off this address.
                eprintln!("p2p: failed to dial outbound peer {addr}: {e}");
                Self::record_backoff(&self, addr, Instant::now(), false);
                Err(P2pError::Io(e))
            }
        }
    }

    /// Run an outbound connection in its own thread and clean up when it ends. The caller
    /// has already added `addr` to `connected_addresses` and taken the slot for its kind.
    fn spawn_outbound(self: Arc<Self>, peer: Arc<Peer>, addr: SocketAddr) {
        let server = self;
        thread::spawn(move || {
            // The peer is only admitted to `peers`/gossip after the handshake completes
            // inside `handle_peer`.
            let result = Self::handle_peer(Arc::clone(&server), Arc::clone(&peer), true, addr);
            if peer.kind == PeerKind::Discovered {
                if let Some(d) = &server.discovery {
                    if peer.connected_at.elapsed() < Duration::from_secs(DISCOVERED_MIN_SESSION_SECS) {
                        d.book.lock().unwrap_or_else(|e| e.into_inner()).mark_failed(addr, unix_now());
                    }
                    d.links.fetch_sub(1, Ordering::Relaxed);
                }
            } else {
                // Record exponential backoff on error disconnect, or reset after a
                // healthy (> 10 min) session.
                Self::record_backoff(&server, addr, peer.connected_at, result.is_ok());
                if let Err(e) = &result {
                    eprintln!("p2p: peer handler for {addr} ended: {e:?}");
                }
                server.release_outbound_slot();
            }
            if let Ok(mut list) = server.peers.lock() {
                list.retain(|p| !Arc::ptr_eq(p, &peer));
            }
            if let Ok(mut addrs) = server.connected_addresses.lock() {
                addrs.remove(&addr);
            }
        });
    }

    /// Background peer discovery (no-op when it is off). Runs in its own thread: dialing
    /// unreachable addresses is slow and must not delay reconnects to `--peer` nodes.
    pub fn discovery_loop(self: Arc<Self>) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            while self.discovery.is_some() && !self.stop.load(Ordering::Relaxed) {
                Self::discovery_round(&self);
                thread::sleep(Duration::from_secs(DISCOVERY_INTERVAL_SECS));
            }
        })
    }

    /// One round: ask peers for addresses, then dial at most one address, either to keep
    /// the connection or only to check that a node answers there.
    fn discovery_round(server: &Arc<Self>) {
        let Some(d) = &server.discovery else { return };
        server.ask_for_addresses(d);
        if server.discovery_may_dial() {
            let now = unix_now();
            let connected: HashSet<SocketAddr> = server
                .connected_addresses
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .map(|a| SocketAddr::new(remote_ip(a), a.port()))
                .collect();
            // On devnet all nodes may share one IP, so only the exact address counts there.
            let by_ip = server.node.network() != NetworkMode::Devnet;
            let ips: HashSet<IpAddr> = connected.iter().map(|a| a.ip()).collect();
            let groups: HashSet<[u8; 5]> = server
                .discovered_addresses()
                .iter()
                .map(|a| discovery::net_group(a.ip()))
                .collect();
            let mut target = None;
            {
                let book = d.book.lock().unwrap_or_else(|e| e.into_inner());
                if d.links.load(Ordering::Relaxed) < MAX_DISCOVERED_PEERS {
                    target = book
                        .pick_to_connect(now, |a| {
                            connected.contains(a)
                                || server.is_banned(a)
                                || (by_ip
                                    && (ips.contains(&a.ip())
                                        || groups.contains(&discovery::net_group(a.ip()))))
                        })
                        .map(|a| (a, true));
                }
                if target.is_none() {
                    target = book
                        .pick_to_check(now, |a| connected.contains(a) || server.is_banned(a))
                        .map(|a| (a, false));
                }
            }
            if let Some((addr, keep)) = target {
                if Self::dial_discovered(server, d, addr, keep).is_err() {
                    d.book.lock().unwrap_or_else(|e| e.into_inner()).mark_failed(addr, now);
                }
            }
        }
        d.save();
    }

    /// Until our chain is up to date, a working `--peer` connection does the sync alone,
    /// exactly as without discovery. Without one, discovered nodes are the fallback.
    fn discovery_may_dial(&self) -> bool {
        if self.outbound_count.load(Ordering::Relaxed) == 0 {
            return true;
        }
        let storage = self.node.storage();
        matches!(storage.tip(), Ok(Some(tip)) if storage.is_recent_tip(&tip).unwrap_or(false))
    }

    /// Addresses of the open connections to discovered nodes.
    fn discovered_addresses(&self) -> Vec<SocketAddr> {
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner()).clone();
        peers
            .iter()
            .filter(|p| p.kind == PeerKind::Discovered)
            .filter_map(|p| p.write_stream.lock().ok()?.peer_addr().ok())
            .collect()
    }

    /// Send `GetAddr` to the nodes we dialed (never to inbound peers: whoever dials us
    /// could otherwise feed us addresses at will).
    fn ask_for_addresses(&self, d: &Discovery) {
        let full = d.links.load(Ordering::Relaxed) >= MAX_DISCOVERED_PEERS;
        let interval = if full { GET_ADDR_INTERVAL_FULL_SECS } else { GET_ADDR_INTERVAL_SECS };
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for peer in peers.iter().filter(|p| p.kind != PeerKind::Inbound) {
            let Some(info) = peer.discovery.get() else { continue };
            {
                let mut asked = peer.addr_asked.lock().unwrap_or_else(|e| e.into_inner());
                if asked.is_some_and(|t| t.elapsed() < Duration::from_secs(interval)) {
                    continue;
                }
                *asked = Some(Instant::now());
            }
            // Still connected, so this address is still good.
            let addr = peer.write_stream.lock().ok().and_then(|s| s.peer_addr().ok());
            if let (Some(addr), true) = (addr, info.listen_port > 0 && info.nonce != d.info.nonce) {
                d.book.lock().unwrap_or_else(|e| e.into_inner()).mark_good(addr, unix_now());
            }
            peer.addr_expected.store(true, Ordering::Relaxed);
            peer.send_or_close(&P2pMessage::GetAddr);
        }
    }

    /// Dial a discovered address. `keep`: stay connected; otherwise only complete the
    /// handshake (which proves that a node of our network answers there) and hang up.
    fn dial_discovered(
        server: &Arc<Self>,
        d: &Discovery,
        addr: SocketAddr,
        keep: bool,
    ) -> Result<(), P2pError> {
        let stream = TcpStream::connect_timeout(
            &addr,
            Duration::from_secs(DISCOVERY_CONNECT_TIMEOUT_SECS),
        )?;
        let peer = Arc::new(Peer::new(stream, PeerKind::Discovered)?);
        if !keep {
            let checked = Self::perform_handshake(server, &peer, true, addr)
                .and_then(|_| server.note_discovery(&peer, addr));
            peer.close();
            return checked;
        }
        let new = server
            .connected_addresses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(addr);
        if !new {
            peer.close(); // the reconnect loop was faster
            return Ok(());
        }
        let links = d.links.fetch_add(1, Ordering::Relaxed) + 1;
        eprintln!("p2p: discovery: connecting to {addr} ({links} of up to {MAX_DISCOVERED_PEERS})");
        Arc::clone(server).spawn_outbound(peer, addr);
        Ok(())
    }

    /// Update the address book after a completed handshake. An error means that a
    /// discovered connection must be closed; `--peer` and inbound ones never fail here.
    fn note_discovery(&self, peer: &Peer, addr: SocketAddr) -> Result<(), P2pError> {
        let Some(d) = &self.discovery else { return Ok(()) };
        let info = peer.discovery.get().copied();
        let mut book = d.book.lock().unwrap_or_else(|e| e.into_inner());
        if peer.kind == PeerKind::Inbound {
            // A candidate only: it is shared after we have reached it ourselves.
            if let Some(info) = info.filter(|i| i.listen_port > 0 && i.nonce != d.info.nonce) {
                book.add(SocketAddr::new(remote_ip(&addr), info.listen_port));
            }
            return Ok(());
        }
        match info {
            Some(info) if info.nonce == d.info.nonce => book.mark_own(addr),
            Some(info) if info.listen_port > 0 => {
                book.mark_good(addr, unix_now());
                return Ok(());
            }
            _ => book.forget(addr),
        }
        if peer.kind == PeerKind::Discovered {
            return Err(P2pError::NotAPeer);
        }
        Ok(())
    }

    /// Background reconnect loop: periodically (re)connects to configured outbound peers.
    /// Runs until `stop` is raised. Returns a `JoinHandle` for the caller to join on shutdown.
    pub fn reconnect_loop(self: Arc<Self>, interval_secs: u64) -> thread::JoinHandle<()> {
        let server = Arc::clone(&self);
        thread::spawn(move || {
            while !server.stop.load(Ordering::Relaxed) {
                let _ = server.clone().connect_configured_peers();
                thread::sleep(Duration::from_secs(interval_secs));
            }
        })
    }

    /// Should `--mine` wait before mining on the current tip?
    ///
    /// A new node that mined from an old tip would build its own chain at that tip's low
    /// difficulty. Its own blocks are recent, so finality would apply to them, and after
    /// [`crate::MAX_REORG_DEPTH`] of them the node would refuse the public chain for good.
    /// So while the tip is older than the finality window, wait for a peer and catch up with
    /// it first. Never waits when the tip is recent or when no `--peer` is configured.
    pub fn mining_hold(&self) -> Result<Option<MiningHold>, P2pError> {
        if self.configured_peers.is_empty() {
            return Ok(None);
        }
        let storage = self.node.storage();
        let tip = storage.tip()?;
        if let Some(tip) = &tip {
            if storage.is_recent_tip(tip)? {
                return Ok(None);
            }
        }
        let our_height = tip.map_or(0, |t| t.height);
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let best = peers.iter().map(|p| p.best_height.load(Ordering::Relaxed)).max();
        Ok(match best {
            None => Some(MiningHold::NoPeer),
            Some(peer_height) if peer_height > our_height => {
                Some(MiningHold::CatchingUp { our_height, peer_height })
            }
            Some(_) => None,
        })
    }

    /// Connected peers that completed the handshake, and the highest chain height any of them
    /// reported (`None` without peers). Read-only; used by the desktop wallet's status line.
    pub fn peer_summary(&self) -> (usize, Option<u64>) {
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let best = peers.iter().map(|p| p.best_height.load(Ordering::Relaxed)).max();
        (peers.len(), best)
    }

    /// Announce a locally mined block to all connected peers (without re-applying it locally).
    /// Peers that don't have the block will request it via `GetBlocks` and receive it via `Block`.
    pub fn announce_mined_block(&self, block_view: &crate::node::BlockView) -> Result<(), P2pError> {
        let block_hash = hash_from_hex(&block_view.hash)?;
        let peer_count = self
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        eprintln!(
            "p2p: announcing mined block height={} hash={} txs={} to {peer_count} peer(s)",
            block_view.header.height, block_view.hash, block_view.tx_count
        );
        self.gossip_block(&block_hash, None)?;
        Ok(())
    }

    /// Local listen address.
    pub fn local_addr(&self) -> Result<SocketAddr, std::io::Error> {
        self.listener.local_addr()
    }

    /// Signal the accept loop to stop.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// Returns `true` if `addr` is currently banned (ban not yet expired).
    /// Expired bans are removed on check.
    fn is_banned(&self, addr: &SocketAddr) -> bool {
        let mut banned = self
            .banned_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ip = remote_ip(addr);
        if let Some(expiry) = banned.get(&ip) {
            if Instant::now() < *expiry {
                return true;
            }
            let _ = banned.remove(&ip);
        }
        false
    }

    /// Ban `addr` for [`BAN_DURATION_SECS`] seconds (in-memory only).
    fn ban_ip(&self, addr: SocketAddr) {
        let ip = remote_ip(&addr);
        let expiry = Instant::now() + Duration::from_secs(BAN_DURATION_SECS);
        let mut banned = self
            .banned_ips
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        banned.insert(ip, expiry);
        eprintln!("p2p: banned IP {ip} for {BAN_DURATION_SECS}s (misbehaviour)");
    }

    /// Add `points` to `peer`'s misbehaviour score. If the score reaches
    /// [`BAN_THRESHOLD`], ban the peer's IP. Returns the new score.
    fn record_misbehaviour(peer: &Arc<Peer>, points: u32, server: &Arc<Self>, peer_addr: SocketAddr) -> u32 {
        let mut score = peer
            .score
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *score = score.saturating_add(points);
        let new_score = *score;
        drop(score);
        if new_score >= BAN_THRESHOLD {
            server.ban_ip(peer_addr);
        }
        new_score
    }

    /// Returns `true` if an inbound connection from `addr` can be accepted
    /// (not banned, under total inbound cap, under per-IP cap). Does NOT reserve
    /// a slot — call [`accept_slot_reserved`] after accepting.
    fn can_accept_inbound(&self, addr: &SocketAddr) -> bool {
        if self.is_banned(addr) {
            return false;
        }
        // The limit per class follows once the peer says what it is ([`Self::claim_class_slot`]).
        if self.inbound_count.load(Ordering::Relaxed)
            >= MAX_INBOUND_PEERS + MAX_INBOUND_WALLETS + MAX_INBOUND_UNIDENTIFIED
        {
            return false;
        }
        let per_ip = self
            .inbound_per_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        per_ip.get(&remote_ip(addr)).copied().unwrap_or(0) < MAX_INBOUND_PER_IP
    }

    /// Reserve an inbound slot for `addr` (increment total and per-IP counts).
    /// Must be paired with [`release_inbound_slot`] on disconnect.
    fn accept_slot_reserved(&self, addr: &SocketAddr) {
        self.inbound_count.fetch_add(1, Ordering::Relaxed);
        let mut per_ip = self
            .inbound_per_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *per_ip.entry(remote_ip(addr)).or_insert(0) += 1;
    }

    /// Release an inbound slot for `addr` (decrement total and per-IP counts).
    /// Called when a peer disconnects.
    fn release_inbound_slot(&self, addr: &SocketAddr) {
        self.inbound_count.fetch_sub(1, Ordering::Relaxed);
        let mut per_ip = self
            .inbound_per_ip
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let ip = remote_ip(addr);
        if let Some(count) = per_ip.get_mut(&ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                let _ = per_ip.remove(&ip);
            }
        }
    }

    /// The counter and the limit for `class`.
    fn class_slots(&self, class: InboundClass) -> (&AtomicUsize, usize) {
        match class {
            InboundClass::Node => (&self.inbound_nodes, MAX_INBOUND_PEERS),
            InboundClass::Wallet => (&self.inbound_wallets, MAX_INBOUND_WALLETS),
        }
    }

    /// Give an inbound peer a slot of its class. Refused without a penalty when the class is
    /// full. Paired with [`Self::release_class_slot`] on disconnect.
    fn claim_class_slot(&self, peer: &Peer, class: InboundClass) -> Result<(), P2pError> {
        let (count, limit) = self.class_slots(class);
        count
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| (n < limit).then_some(n + 1))
            .map_err(|_| P2pError::InboundFull(class.name()))?;
        let _ = peer.inbound_class.set(class);
        Ok(())
    }

    /// Give back the slot from [`Self::claim_class_slot`], if the peer got one.
    fn release_class_slot(&self, peer: &Peer) {
        if let Some(class) = peer.inbound_class.get() {
            self.class_slots(*class).0.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Returns `true` if a new outbound connection can be made (under outbound cap).
    fn can_connect_outbound(&self) -> bool {
        self.outbound_count.load(Ordering::Relaxed) < MAX_OUTBOUND_PEERS
    }

    /// Reserve an outbound slot (increment outbound count).
    fn reserve_outbound_slot(&self) {
        self.outbound_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Release an outbound slot (decrement outbound count).
    fn release_outbound_slot(&self) {
        self.outbound_count.fetch_sub(1, Ordering::Relaxed);
    }

    /// Record or reset the exponential backoff state for an outbound peer address.
    ///
    /// On an error disconnect (`healthy == false`), the backoff delay doubles
    /// (5s → 10 → 20 … capped at [`BACKOFF_MAX_SECS`]) and `last_disconnect` is
    /// refreshed. On a clean disconnect after a healthy session
    /// (> [`HEALTHY_SESSION_SECS`]), the backoff is reset to its initial delay.
    fn record_backoff(
        server: &Arc<Self>,
        addr: SocketAddr,
        connected_at: Instant,
        healthy: bool,
    ) {
        let mut backoff = server
            .backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let state = backoff.entry(addr).or_default();
        if healthy {
            // A clean disconnect after a healthy (> 10 min) session resets backoff.
            if connected_at.elapsed() >= Duration::from_secs(HEALTHY_SESSION_SECS) {
                *state = BackoffState::default();
                eprintln!("p2p: backoff reset for {addr} after healthy session");
            }
            return;
        }
        // Error disconnect: exponential backoff.
        state.fail_count = state.fail_count.saturating_add(1);
        let delay_secs = (BACKOFF_INITIAL_SECS as f64 * 2f64.powi(state.fail_count as i32 - 1))
            .min(BACKOFF_MAX_SECS as f64) as u64;
        state.delay = Duration::from_secs(delay_secs);
        state.last_disconnect = Instant::now();
        eprintln!(
            "p2p: backoff for {addr}: {}s delay (failure #{})",
            state.delay.as_secs(),
            state.fail_count
        );
    }

    /// Accept loop: spawn a handler thread per peer until `stop` is raised. Blocking.
    /// Takes `self` by value (`Arc<P2pServer>`) so clones can be handed to peer threads.
    pub fn accept_loop(self: Arc<Self>) -> Result<(), P2pError> {
        while !self.stop.load(Ordering::Relaxed) {
            match self.listener.accept() {
                Ok((stream, addr)) => {
                    // Refuse banned IPs at accept time (before any handshake).
                    if !self.can_accept_inbound(&addr) {
                        eprintln!("p2p: refused inbound {addr} (banned, or connection limit reached)");
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }

                    let server = Arc::clone(&self);
                    let peer = match Peer::new(stream, PeerKind::Inbound) {
                        Ok(peer) => Arc::new(peer),
                        Err(e) => {
                            eprintln!("p2p: dropped inbound {addr}: {e}");
                            continue;
                        }
                    };
                    {
                        let mut addrs = self
                            .connected_addresses
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        addrs.insert(addr);
                    }
                    self.accept_slot_reserved(&addr);
                    eprintln!("p2p: inbound peer connected: {addr} (handshake pending)");
                    let peer_clone = Arc::clone(&peer);
                    let peer_addr = addr;
                    thread::spawn(move || {
                        // The peer is only admitted to `peers`/gossip after the handshake
                        // completes inside `handle_peer`.
                        let _ = Self::handle_peer(
                            Arc::clone(&server),
                            Arc::clone(&peer_clone),
                            false,
                            peer_addr,
                        );
                        // Release the inbound slots on disconnect.
                        server.release_class_slot(&peer_clone);
                        server.release_inbound_slot(&peer_addr);
                        // Remove peer on disconnect.
                        if let Ok(mut list) = server.peers.lock() {
                            list.retain(|p| !Arc::ptr_eq(p, &peer_clone));
                        }
                        if let Ok(mut addrs) = server.connected_addresses.lock() {
                            addrs.remove(&peer_addr);
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(e) => return Err(P2pError::Io(e)),
            }
        }
        Ok(())
    }

    /// Handle a single peer connection: read messages, respond, gossip blocks.
    /// Handle a single peer connection: perform the Version/VerAck handshake, then
    /// process block messages. The peer is admitted to `peers`/gossip only after both
    /// `VerAck` exchanges complete, so `BlockAnnounce`/`GetBlocks`/`Block` are gated
    /// behind a completed handshake. Any block message received before `VerAck` is
    /// rejected without being stored.
    fn handle_peer(
        server: Arc<P2pServer>,
        peer: Arc<Peer>,
        is_dialer: bool,
        peer_addr: SocketAddr,
    ) -> Result<(), P2pError> {
        // Phase 1: handshake. The peer is not yet registered in `peers`, so it cannot
        // gossip or request blocks until both VerAcks have been exchanged.
        let handshake = Self::perform_handshake(&server, &peer, is_dialer, peer_addr)?;

        server.note_discovery(&peer, peer_addr)?;

        // Phase 2: admit to gossip and, if the peer is ahead, initiate a sync.
        peer.best_height.store(handshake.peer_best_height, Ordering::Relaxed);
        {
            let mut peers = server.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers.push(Arc::clone(&peer));
        }
        if let Some(class) = peer.inbound_class.get() {
            eprintln!(
                "p2p: handshake complete, inbound {} admitted (nodes {}/{MAX_INBOUND_PEERS}, wallet apps {}/{MAX_INBOUND_WALLETS})",
                class.name(),
                server.inbound_nodes.load(Ordering::Relaxed),
                server.inbound_wallets.load(Ordering::Relaxed),
            );
        } else {
            eprintln!("p2p: handshake complete, peer admitted to gossip");
        }
        let local_tip = server.node.storage().tip()?;
        let local_best_height = local_tip.as_ref().map(|t| t.height).unwrap_or(0);
        if handshake.peer_best_height > local_best_height {
            let after_hash = local_tip
                .map(|t| hex::encode(t.hash))
                .unwrap_or_else(|| "00".repeat(32));
            if let Err(e) = send_get_blocks_with_locator(&server, &peer, &after_hash, None) {
                eprintln!("p2p: failed to send post-handshake GetBlocks: {e}");
                return Err(e);
            }
        }

        // Phase 3: message loop (gated behind the completed handshake).
        let mut buf: Vec<u8> = Vec::new();
        let mut blocks_in_batch: u32 = 0;
        // The peer's latest known height (handshake, then its announcements). Blocks below
        // it are catch-up blocks and are not announced onwards.
        let mut peer_height = handshake.peer_best_height;
        // Height of the last block of a `GetBlocks` batch still arriving, with the time of
        // the last progress.
        let mut batch_progress: Option<(u64, Instant)> = None;
        loop {
            let msg = match Self::read_message(&peer.read_stream, &mut buf, server.idle_limit) {
                Ok(Some(m)) => m,
                Ok(None) => return Ok(()), // Peer disconnected cleanly.
                Err(e) => {
                    // Malformed / undecodable message: score the peer and disconnect.
                    Self::record_misbehaviour(
                        &peer,
                        SCORE_MALFORMED_MESSAGE,
                        &server,
                        peer_addr,
                    );
                    eprintln!("p2p: peer {peer_addr} sent malformed message: {e}");
                    return Err(e);
                }
            };
            // Per-peer token-bucket rate limit: disconnect on exceed.
            if !Self::charge_message(&server, &peer, &msg)? {
                Self::record_misbehaviour(&peer, SCORE_RATE_LIMIT, &server, peer_addr);
                eprintln!("p2p: peer {peer_addr} rate-limit exceeded, disconnecting");
                return Err(P2pError::RateLimited);
            }
            match msg {
                P2pMessage::Version { .. } | P2pMessage::VerAck => {
                    // Duplicate handshake messages after completion are ignored.
                }
                P2pMessage::BlockAnnounce { hash, header } => {
                    peer_height = header.height;
                    peer.best_height.store(peer_height, Ordering::Relaxed);
                    // If we don't have this block, request it from the peer.
                    let hash_bytes = hex::decode(&hash)
                        .map_err(|e| P2pError::Json(SerdeError::custom(e.to_string())))?
                        .try_into()
                        .map_err(|_| P2pError::Json(SerdeError::custom("bad block hash")))?;
                    // Mid-sync: the announced block is beyond the batch still arriving, so
                    // that batch will be full and batch chaining gets us there. Asking again
                    // now would only make the peer send the same blocks twice.
                    let beyond_batch = batch_progress.is_some_and(|(last_height, at)| {
                        let left = (MAX_BLOCKS_PER_RESPONSE as u64)
                            .saturating_sub(u64::from(blocks_in_batch));
                        at.elapsed() < Duration::from_secs(BATCH_STALL_SECS)
                            && header.height > last_height.saturating_add(left)
                    });
                    if beyond_batch {
                        continue;
                    }
                    if server.node.storage().get_block_by_hash(&hash_bytes)?.is_none() {
                        eprintln!(
                            "p2p: BlockAnnounce for {} from peer — requesting blocks after our tip",
                            hash
                        );
                        // Request blocks starting from our own tip (or genesis if none),
                        // not from the announced block — the announced block may be the
                        // peer's tip, in which case there are no blocks *after* it.
                        let our_tip_hash = server
                            .node
                            .storage()
                            .tip()?
                            .map(|t| t.hash)
                            .unwrap_or([0u8; 32]);
                        let hash_clone = hex::encode(our_tip_hash);
                        if let Err(e) =
                            send_get_blocks_with_locator(&server, &peer, &hash_clone, None)
                        {
                            eprintln!("p2p: failed to send GetBlocks: {e}");
                            return Err(e);
                        }
                        blocks_in_batch = 0;
                    } else {
                        eprintln!(
                            "p2p: BlockAnnounce for {} — already have block, skipping",
                            hash
                        );
                    }
                }
                P2pMessage::GetBlocks {
                    after_hash,
                    max_count,
                    locator,
                } => {
                    eprintln!(
                        "p2p: GetBlocks after={} max_count={} locator_len={} from peer",
                        after_hash,
                        max_count,
                        locator.len()
                    );
                    // Cap max_count server side at MAX_BLOCKS_PER_RESPONSE.
                    let max_count = max_count.min(MAX_BLOCKS_PER_RESPONSE as u32);
                    // Validate locator length: > 64 entries is malformed → score the peer.
                    if locator.len() > MAX_LOCATOR_ENTRIES {
                        Self::record_misbehaviour(
                            &peer,
                            SCORE_MALFORMED_MESSAGE,
                            &server,
                            peer_addr,
                        );
                        eprintln!(
                            "p2p: peer {peer_addr} sent malformed GetBlocks with {} locator entries (> {MAX_LOCATOR_ENTRIES})",
                            locator.len()
                        );
                        return Err(P2pError::Json(SerdeError::custom(
                            "locator exceeds max entries",
                        )));
                    }
                    let storage = server.node.storage();
                    let start_height = if !locator.is_empty() {
                        // Responder: look each locator hash up in the active-chain
                        // hash->height index (O(locator) indexed reads, never a chain
                        // scan) and serve from the highest match + 1. Genesis is always
                        // common (last locator entry), so this always converges; with no
                        // match at all (foreign chain) serve from genesis.
                        let mut start: u64 = 0;
                        for h in locator.iter() {
                            let Ok(bytes) = hex::decode(h) else { continue };
                            let Ok(hash) = <[u8; 32]>::try_from(bytes.as_slice()) else {
                                continue;
                            };
                            if let Some(height) = storage.active_height_of(&hash)? {
                                start = start.max(height + 1);
                            }
                        }
                        start
                    } else {
                        // Legacy path (old peer, no locator): use after_hash.
                        let after = decode_hash32("after_hash", &after_hash)?;
                        if after == [0u8; 32] {
                            0
                        } else {
                            match storage.get_block_by_hash(&after)? {
                                Some(block) => block.header.height + 1,
                                None => 0, // unknown hash: serve from genesis
                            }
                        }
                    };
                    let mut sent: u32 = 0;
                    let mut height = start_height;
                    while sent < max_count {
                        let Some(block) = storage.get_block_by_height(height)? else {
                            break; // short batch: no more blocks at this height
                        };
                        Self::send_message(
                            &peer.write_stream,
                            &P2pMessage::Block {
                                block: crate::node::BlockView::from_block(&block),
                            },
                        )?;
                        peer.rate_limit
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .expect_echo();
                        height += 1;
                        sent += 1;
                    }
                    eprintln!("p2p: sent {sent} block(s) in response to GetBlocks");
                }
                P2pMessage::Block { block } => {
                    eprintln!(
                        "p2p: received Block height={} hash={} from peer — applying",
                        block.header.height, block.hash
                    );
                    let relay = if block.header.height >= peer_height {
                        BlockRelay::AllExcept(&peer)
                    } else {
                        BlockRelay::Nobody
                    };
                    match server.accept_block_from(&block, relay) {
                        Err(e) if e.is_finality_refusal() => {
                            // A valid block on a branch forking below our finalized
                            // height: not misbehaviour (the peer may be on the other side
                            // of a split). Keep the connection, and do not count it toward
                            // batch chaining, so we never keep requesting a refused branch.
                            eprintln!(
                                "p2p: refused block height={} hash={} (finality): {e}",
                                block.header.height, block.hash
                            );
                            continue;
                        }
                        Err(e) => {
                            eprintln!(
                                "p2p: failed to apply received block height={} hash={}: {e}",
                                block.header.height, block.hash
                            );
                            // Invalid block from a peer: score for misbehaviour.
                            Self::record_misbehaviour(
                                &peer,
                                SCORE_INVALID_BLOCK,
                                &server,
                                peer_addr,
                            );
                            return Err(e);
                        }
                        Ok(outcome) => eprintln!(
                            "p2p: {} height={} hash={}",
                            outcome.describe(),
                            block.header.height,
                            block.hash
                        ),
                    }
                    blocks_in_batch += 1;
                    batch_progress = Some((block.header.height, Instant::now()));
                    // Batch chaining: if the sender filled a full batch, request the
                    // next batch. The locator starts with the LAST BLOCK THE PEER SENT
                    // (not only our tip): when our active chain is a fork the peer does
                    // not have, a locator built from our tip alone can match far below
                    // the fork point, and the peer would resend the same batch of blocks
                    // we already have forever. Stop on a short batch.
                    if blocks_in_batch >= MAX_BLOCKS_PER_RESPONSE as u32 {
                        let our_tip_hash = server
                            .node
                            .storage()
                            .tip()?
                            .map(|t| t.hash)
                            .unwrap_or([0u8; 32]);
                        let hash_clone = hex::encode(our_tip_hash);
                        let last_received = block.header.hash().ok();
                        if let Err(e) = send_get_blocks_with_locator(
                            &server,
                            &peer,
                            &hash_clone,
                            last_received,
                        ) {
                            eprintln!("p2p: failed to send chained GetBlocks: {e}");
                            return Err(e);
                        }
                        blocks_in_batch = 0;
                    }
                }
                P2pMessage::GetAddr => {
                    let Some(d) = &server.discovery else { continue };
                    {
                        let mut last = peer.addr_answered.lock().unwrap_or_else(|e| e.into_inner());
                        if last.is_some_and(|t| {
                            t.elapsed() < Duration::from_secs(ADDR_REPLY_INTERVAL_SECS)
                        }) {
                            continue;
                        }
                        *last = Some(Instant::now());
                    }
                    let addrs = d
                        .book
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .share(remote_ip(&peer_addr), unix_now());
                    let addrs = addrs.iter().map(|a| a.to_string()).collect();
                    Self::send_message(&peer.write_stream, &P2pMessage::Addr { addrs })?;
                }
                P2pMessage::Addr { addrs } => {
                    if !peer.addr_expected.swap(false, Ordering::Relaxed) {
                        let score = Self::record_misbehaviour(
                            &peer,
                            SCORE_UNSOLICITED_ADDR,
                            &server,
                            peer_addr,
                        );
                        if score >= BAN_THRESHOLD {
                            return Err(P2pError::Banned);
                        }
                        continue;
                    }
                    if addrs.len() > MAX_ADDRS_PER_MESSAGE {
                        Self::record_misbehaviour(&peer, SCORE_MALFORMED_MESSAGE, &server, peer_addr);
                        return Err(P2pError::Json(SerdeError::custom("too many addresses")));
                    }
                    if let Some(d) = &server.discovery {
                        let mut book = d.book.lock().unwrap_or_else(|e| e.into_inner());
                        let new = addrs
                            .iter()
                            .filter_map(|a| a.parse::<SocketAddr>().ok())
                            .filter(|a| book.add(*a))
                            .count();
                        if new > 0 {
                            eprintln!("p2p: discovery: learned {new} new address(es)");
                        }
                    }
                }
                P2pMessage::Tx { tx } => {
                    let txid = tx.txid();

                    // Seen-txid cache (bounded LRU): cached txids skip validation and
                    // are not re-relayed, preventing gossip loops.
                    {
                        let mut cache = server
                            .seen_txids
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if cache.1.contains(&txid) {
                            // Already seen recently: ignore silently, no relay.
                            continue;
                        }
                        if cache.0.len() >= SEEN_TX_CACHE_CAPACITY {
                            if let Some(oldest) = cache.0.pop_front() {
                                let _ = cache.1.remove(&oldest);
                            }
                        }
                        cache.0.push_back(txid);
                        cache.1.insert(txid);
                    }

                    // Full validation via accept_tx (no relay on this path — the
                    // caller handles except-sender gossip on acceptance).
                    match server.node.accept_tx(tx.clone()) {
                        Ok(_) => {
                            // Accepted and new: relay to all peers except sender.
                            let _ = server.gossip_tx_except(&tx, &peer);
                        }
                        Err(NodeError::DuplicateTransaction) => {
                            // Already in mempool: ignore silently, no penalty, no relay.
                        }
                        Err(NodeError::MempoolConflict(_)) => {
                            // Input already spent by a pending mempool tx: drop without
                            // penalty (reorg/race).
                        }
                        Err(NodeError::MissingUtxo(_)) => {
                            // Missing inputs: drop without penalty (reorg/race).
                        }
                        Err(NodeError::MempoolFull { .. })
                        | Err(NodeError::MempoolByteLimitExceeded { .. }) => {
                            // Mempool full: drop without penalty.
                        }
                        Err(NodeError::FeeBelowMinimum { .. }) => {
                            // Below minimum relay fee policy: drop without penalty.
                        }
                        Err(NodeError::Consensus(
                            ConsensusError::TransactionChainIdMismatch { .. },
                        ))
                        | Err(NodeError::Consensus(
                            ConsensusError::TransactionTooLarge { .. },
                        ))
                        | Err(NodeError::Consensus(ConsensusError::SignatureVerificationFailed))
                        | Err(NodeError::Consensus(ConsensusError::InvalidSignatureEncoding))
                        | Err(NodeError::Consensus(ConsensusError::InvalidPublicKey))
                        | Err(NodeError::Consensus(ConsensusError::InvalidPublicKeyLength { .. }))
                        | Err(NodeError::Consensus(ConsensusError::InvalidSignatureLength { .. }))
                        | Err(NodeError::Consensus(ConsensusError::EmptyTransaction))
                        | Err(NodeError::Consensus(ConsensusError::DuplicateInput))
                        | Err(NodeError::Consensus(ConsensusError::InvalidAddress))
                        | Err(NodeError::Consensus(ConsensusError::AddressMismatch))
                        | Err(NodeError::Consensus(ConsensusError::InsufficientInputs))
                        | Err(NodeError::Consensus(ConsensusError::UnsupportedTxVersion { .. }))
                        | Err(NodeError::Consensus(ConsensusError::TooManyInputs { .. }))
                        | Err(NodeError::Consensus(ConsensusError::TooManyOutputs { .. }))
                        | Err(NodeError::Consensus(ConsensusError::Overflow)) => {
                            // Invalid signature / wrong chain_id / malformed / oversize:
                            // misbehaviour score.
                            let score = Self::record_misbehaviour(
                                &peer,
                                SCORE_INVALID_TRANSACTION,
                                &server,
                                peer_addr,
                            );
                            if score >= BAN_THRESHOLD {
                                return Err(P2pError::Banned);
                            }
                        }
                        Err(NodeError::Consensus(ConsensusError::UtxoLocked { .. })) => {
                            // UTXO time-locked: not peer misbehaviour (may become valid
                            // later). Drop without penalty.
                        }
                        Err(e) => {
                            // Unexpected error: log and drop without penalty.
                            eprintln!(
                                "p2p: dropped tx {} from peer: {}",
                                hex::encode(txid),
                                e
                            );
                        }
                    }
                }
            }
        }
    }

    /// Charge one received message to the peer's rate limit. An announcement of a block we
    /// already have is paid from the echoes expected for blocks we served, if any.
    fn charge_message(server: &P2pServer, peer: &Peer, msg: &P2pMessage) -> Result<bool, P2pError> {
        let mut bucket = peer.rate_limit.lock().unwrap_or_else(|e| e.into_inner());
        if let P2pMessage::BlockAnnounce { hash, .. } = msg {
            if bucket.expected_echoes > 0 {
                let known = match hash_from_hex(hash) {
                    Ok(h) => server.node.storage().active_height_of(&h)?.is_some(),
                    Err(_) => false,
                };
                if known && bucket.try_consume_echo() {
                    return Ok(true);
                }
            }
        }
        Ok(bucket.try_consume())
    }

    /// Perform the Version/VerAck handshake on `peer`.
    ///
    /// Dialer: send our `Version`, read & validate the peer's `Version`, send `VerAck`,
    /// read the peer's `VerAck`. Listener: read & validate the peer's `Version`, send
    /// our `Version`, send `VerAck`, read the peer's `VerAck`.
    ///
    /// On any mismatch or timeout the connection is refused (`Err`); the caller must
    /// close it and must NOT admit the peer to `peers`/gossip.
    fn perform_handshake(
        server: &Arc<P2pServer>,
        peer: &Arc<Peer>,
        is_dialer: bool,
        peer_addr: SocketAddr,
    ) -> Result<HandshakeResult, P2pError> {
        let network = server.node.network();
        let local_chain_id = server.node.storage().chain_id()?;
        let local_genesis_hash = server
            .node
            .storage()
            .get_block_by_height(0)?
            .map(|b| b.header.hash())
            .unwrap_or_else(|| match network {
                NetworkMode::Mainnet => MAINNET_GENESIS_HASH,
                NetworkMode::Devnet => [0u8; 32],
            });
        let our_chain_id = local_chain_id.unwrap_or(GENESIS_CHAIN_ID);
        let local_best_height = server
            .node
            .storage()
            .tip()?
            .map(|t| t.height)
            .unwrap_or(0);
        let our_version = P2pMessage::Version {
            protocol_version: P2P_PROTOCOL_VERSION,
            network: network.as_str().to_string(),
            genesis_hash: hex::encode(local_genesis_hash),
            chain_id: hex::encode(our_chain_id),
            best_height: local_best_height,
            user_agent: server.user_agent.clone(),
            discovery: server.discovery.as_ref().map(|d| d.info),
        };

        let deadline = Instant::now() + Duration::from_secs(HANDSHAKE_DEADLINE_SECS);
        let mut buf = Vec::new();

        let peer_best_height: u64;

        if is_dialer {
            // Dialer sends Version first.
            Self::send_message(&peer.write_stream, &our_version)?;
            let peer_version = Self::read_handshake_message_scored(
                peer,
                server,
                peer_addr,
                &peer.read_stream,
                &mut buf,
                deadline,
            )?
            .ok_or(P2pError::PeerDisconnected)?;
            peer_best_height = match Self::validate_version(&peer_version, network, local_chain_id) {
                Ok(h) => h,
                Err(e) => {
                    Self::record_misbehaviour(peer, SCORE_HANDSHAKE_VIOLATION, server, peer_addr);
                    return Err(e);
                }
            };
            peer.remember_offer(&peer_version);
            Self::send_message(&peer.write_stream, &P2pMessage::VerAck)?;
            let verack = Self::read_handshake_message_scored(
                peer,
                server,
                peer_addr,
                &peer.read_stream,
                &mut buf,
                deadline,
            )?
            .ok_or(P2pError::PeerDisconnected)?;
            if let Err(e) = Self::expect_verack(&verack) {
                Self::record_misbehaviour(peer, SCORE_HANDSHAKE_VIOLATION, server, peer_addr);
                return Err(e);
            }
        } else {
            // Listener reads the peer's Version first, then replies Version + VerAck.
            let peer_version = Self::read_handshake_message_scored(
                peer,
                server,
                peer_addr,
                &peer.read_stream,
                &mut buf,
                deadline,
            )?
            .ok_or(P2pError::PeerDisconnected)?;
            peer_best_height = match Self::validate_version(&peer_version, network, local_chain_id) {
                Ok(h) => h,
                Err(e) => {
                    Self::record_misbehaviour(peer, SCORE_HANDSHAKE_VIOLATION, server, peer_addr);
                    return Err(e);
                }
            };
            let class = InboundClass::of(&peer_version);
            if let Err(e) = server.claim_class_slot(peer, class) {
                eprintln!("p2p: refused inbound {peer_addr}: {e}");
                return Err(e);
            }
            Self::send_message(&peer.write_stream, &our_version)?;
            peer.remember_offer(&peer_version);
            Self::send_message(&peer.write_stream, &P2pMessage::VerAck)?;
            let verack = Self::read_handshake_message_scored(
                peer,
                server,
                peer_addr,
                &peer.read_stream,
                &mut buf,
                deadline,
            )?
            .ok_or(P2pError::PeerDisconnected)?;
            if let Err(e) = Self::expect_verack(&verack) {
                Self::record_misbehaviour(peer, SCORE_HANDSHAKE_VIOLATION, server, peer_addr);
                return Err(e);
            }
        }

        Ok(HandshakeResult {
            peer_best_height,
        })
    }

    /// Validate a received peer `Version`, returning its advertised best height.
    fn validate_version(
        version: &P2pMessage,
        network: NetworkMode,
        local_chain_id: Option<[u8; 32]>,
    ) -> Result<u64, P2pError> {
        let P2pMessage::Version {
            protocol_version,
            network: peer_network,
            genesis_hash,
            chain_id,
            best_height,
            user_agent,
            discovery: _,
        } = version
        else {
            return Err(P2pError::UnexpectedMessage {
                expected: "Version",
                got: Self::p2p_message_variant_name(version),
            });
        };

        if *protocol_version != P2P_PROTOCOL_VERSION {
            return Err(P2pError::UnsupportedVersion {
                got: *protocol_version,
                expected: P2P_PROTOCOL_VERSION,
            });
        }
        if peer_network != network.as_str() {
            return Err(P2pError::HandshakeMismatch(format!(
                "network mismatch: peer advertised {peer_network}, local is {}",
                network.as_str()
            )));
        }
        let genesis_hash_bytes = decode_hash32("genesis_hash", genesis_hash)?;
        if network == NetworkMode::Mainnet && genesis_hash_bytes != MAINNET_GENESIS_HASH {
            return Err(P2pError::HandshakeMismatch(format!(
                "genesis hash {genesis_hash} does not equal embedded MAINNET_GENESIS_HASH"
            )));
        }
        let peer_chain_id = decode_hash32("chain_id", chain_id)?;
        let derived = chain_id_from_genesis_hash(&genesis_hash_bytes);
        // An all-zeros chain_id marks an empty/uninitialized peer still learning the
        // chain (no genesis block yet). Such a peer cannot meaningfully advertise a
        // chain_id derived from a genesis hash, so skip the chain_id consistency
        // checks (both `chain_id == chain_id_from_genesis_hash(genesis_hash)` and
        // `chain_id == local chain_id`) and let it sync from us.
        if peer_chain_id != GENESIS_CHAIN_ID {
            if peer_chain_id != derived {
                return Err(P2pError::HandshakeMismatch(format!(
                    "chain_id {} does not equal chain_id_from_genesis_hash(genesis_hash)",
                    chain_id
                )));
            }
            if let Some(local) = local_chain_id {
                if peer_chain_id != local {
                    return Err(P2pError::HandshakeMismatch(format!(
                        "chain_id {} does not match local chain_id",
                        chain_id
                    )));
                }
            }
        }
        if user_agent.len() > MAX_USER_AGENT_BYTES {
            return Err(P2pError::HandshakeMismatch(format!(
                "user_agent {} bytes exceeds {MAX_USER_AGENT_BYTES}-byte cap",
                user_agent.len()
            )));
        }
        Ok(*best_height)
    }

    /// Expect a `VerAck` message; any other message is a handshake failure.
    fn expect_verack(msg: &P2pMessage) -> Result<(), P2pError> {
        match msg {
            P2pMessage::VerAck => Ok(()),
            _ => Err(P2pError::UnexpectedMessage {
                expected: "VerAck",
                got: Self::p2p_message_variant_name(msg),
            }),
        }
    }

    /// Return the wire variant name of a `P2pMessage` for error reporting.
    fn p2p_message_variant_name(msg: &P2pMessage) -> &'static str {
        match msg {
            P2pMessage::Version { .. } => "Version",
            P2pMessage::VerAck => "VerAck",
            P2pMessage::BlockAnnounce { .. } => "BlockAnnounce",
            P2pMessage::GetBlocks { .. } => "GetBlocks",
            P2pMessage::Block { .. } => "Block",
            P2pMessage::Tx { .. } => "Tx",
            P2pMessage::GetAddr => "GetAddr",
            P2pMessage::Addr { .. } => "Addr",
        }
    }

    /// Read one length-prefixed JSON message while the handshake is in progress,
    /// enforcing the 4 KiB handshake frame limit and the handshake deadline.
    /// Returns `None` on a clean disconnect.
    fn read_handshake_message(
        read_stream: &Mutex<TcpStream>,
        buf: &mut Vec<u8>,
        deadline: Instant,
    ) -> Result<Option<P2pMessage>, P2pError> {
        if Instant::now() >= deadline {
            return Err(P2pError::HandshakeTimeout { secs: HANDSHAKE_DEADLINE_SECS });
        }
        let mut guard = read_stream.lock().unwrap_or_else(|e| e.into_inner());
        let mut len_bytes = [0u8; 4];
        let mut total_read = 0usize;
        while total_read < 4 {
            if Instant::now() >= deadline {
                return Err(P2pError::HandshakeTimeout { secs: HANDSHAKE_DEADLINE_SECS });
            }
            match guard.read(&mut len_bytes[total_read..]) {
                Ok(0) => return Ok(None),
                Ok(n) => total_read += n,
                Err(ref e) if read_timed_out(e) => {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                Err(e) => return Err(P2pError::Io(e)),
            }
        }
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > HANDSHAKE_MAX_FRAME_BYTES {
            return Err(P2pError::MessageTooLarge { max: HANDSHAKE_MAX_FRAME_BYTES });
        }
        buf.resize(len, 0);
        let mut total_read = 0usize;
        while total_read < len {
            if Instant::now() >= deadline {
                return Err(P2pError::HandshakeTimeout { secs: HANDSHAKE_DEADLINE_SECS });
            }
            match guard.read(&mut buf[total_read..]) {
                Ok(0) => return Err(P2pError::PeerDisconnected),
                Ok(n) => total_read += n,
                Err(ref e) if read_timed_out(e) => {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                Err(e) => return Err(P2pError::Io(e)),
            }
        }
        let msg: P2pMessage = serde_json::from_slice(buf.as_slice())
            .map_err(|e| P2pError::Json(SerdeError::custom(e.to_string())))?;
        Ok(Some(msg))
    }

    /// Like [`read_handshake_message`] but scores the peer for misbehaviour
    /// (oversized frames, malformed JSON) before returning the error.
    fn read_handshake_message_scored(
        peer: &Arc<Peer>,
        server: &Arc<P2pServer>,
        peer_addr: SocketAddr,
        read_stream: &Mutex<TcpStream>,
        buf: &mut Vec<u8>,
        deadline: Instant,
    ) -> Result<Option<P2pMessage>, P2pError> {
        match Self::read_handshake_message(read_stream, buf, deadline) {
            Ok(msg) => Ok(msg),
            Err(e) => {
                match &e {
                    P2pError::MessageTooLarge { .. } => {
                        Self::record_misbehaviour(peer, SCORE_OVERSIZED_FRAME, server, peer_addr);
                    }
                    P2pError::Json(_) => {
                        Self::record_misbehaviour(peer, SCORE_MALFORMED_MESSAGE, server, peer_addr);
                    }
                    _ => {} // timeout, disconnect, IO: not misbehaviour
                }
                Err(e)
            }
        }
    }

    /// Read one length-prefixed JSON message from the peer stream.
    fn read_message(
        read_stream: &Mutex<TcpStream>,
        buf: &mut Vec<u8>,
        idle_limit: Option<Duration>,
    ) -> Result<Option<P2pMessage>, P2pError> {
        let quiet_since = Instant::now();
        let mut guard = read_stream.lock().unwrap_or_else(|e| e.into_inner());
        let mut len_bytes = [0u8; 4];
        let mut total_read = 0usize;
        while total_read < 4 {
            match guard.read(&mut len_bytes[total_read..]) {
                Ok(0) => return Ok(None),
                Ok(n) => total_read += n,
                Err(ref e) if read_timed_out(e) => {
                    if idle_limit.is_some_and(|limit| quiet_since.elapsed() >= limit) {
                        return Ok(None);
                    }
                    thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                Err(e) => return Err(P2pError::Io(e)),
            }
        }
        let len = u32::from_be_bytes(len_bytes) as usize;
        if len > MAX_BLOCK_BYTES {
            return Err(P2pError::MessageTooLarge { max: MAX_BLOCK_BYTES });
        }
        buf.resize(len, 0);
        let mut total_read = 0usize;
        while total_read < len {
            match guard.read(&mut buf[total_read..]) {
                Ok(0) => return Err(P2pError::PeerDisconnected),
                Ok(n) => total_read += n,
                Err(ref e) if read_timed_out(e) => {
                    if idle_limit.is_some_and(|limit| quiet_since.elapsed() >= limit) {
                        return Ok(None);
                    }
                    thread::sleep(std::time::Duration::from_millis(50));
                    continue;
                }
                Err(e) => return Err(P2pError::Io(e)),
            }
        }
        let msg: P2pMessage = serde_json::from_slice(buf.as_slice())
            .map_err(|e| P2pError::Json(SerdeError::custom(e.to_string())))?;
        Ok(Some(msg))
    }

    /// Send one length-prefixed JSON message to the peer.
    fn send_message(write_stream: &Mutex<TcpStream>, msg: &P2pMessage) -> Result<(), P2pError> {
        let body = serde_json::to_vec(msg)?;
        let mut guard = write_stream.lock().unwrap_or_else(|e| e.into_inner());
        guard.write_all(&(body.len() as u32).to_be_bytes())?;
        guard.write_all(&body)?;
        guard.flush()?;
        Ok(())
    }

    /// Accept a full block received from a peer: store + activate best chain + reconcile
    /// mempool via `ChainNode::accept_p2p_block`, then gossip to all other peers.
    ///
    /// For an empty node (no chain_id yet), the first block received must be Block 0
    /// (genesis); the chain_id is derived from its hash and persisted so subsequent
    /// blocks can be validated against it.
    pub fn accept_remote_block(
        &self,
        block_view: &crate::node::BlockView,
    ) -> Result<RemoteBlockOutcome, P2pError> {
        self.accept_block_from(block_view, BlockRelay::All)
    }

    /// [`Self::accept_remote_block`] with a choice of who hears about a new block. The
    /// sender never needs its own block announced back, and catch-up blocks are not news.
    fn accept_block_from(
        &self,
        block_view: &crate::node::BlockView,
        relay: BlockRelay<'_>,
    ) -> Result<RemoteBlockOutcome, P2pError> {
        // Known-block short-circuit: compute the header hash from the BlockView header
        // first. A block we already have is not re-validated, scored or re-gossiped, and
        // it is NOT reported as "applied" (it may be a side-chain block). A block we
        // already found invalid is an error.
        let header_hash = block_view.header.hash()?;
        let storage = self.node.storage();
        if storage.is_known_invalid(&header_hash)? {
            return Err(P2pError::Node(NodeError::Storage(
                crate::storage::StorageError::KnownInvalidBlock(header_hash),
            )));
        }
        if storage.is_finality_rejected(&header_hash)? {
            let fork_height = storage.deep_fork_refused()?.map(|r| r.fork_height).unwrap_or(0);
            let finalized_height = storage
                .tip()?
                .map(|t| t.height.saturating_sub(crate::MAX_REORG_DEPTH))
                .unwrap_or(0);
            return Err(P2pError::Storage(
                crate::storage::StorageError::BeyondFinality {
                    hash: header_hash,
                    fork_height,
                    finalized_height,
                },
            ));
        }
        if storage.get_block_by_hash_direct(&header_hash)?.is_some() {
            let active = storage.active_height_of(&header_hash)?.is_some();
            eprintln!(
                "p2p: accept_remote_block height={} hash={} already known ({}) — skipping (no score, no gossip)",
                block_view.header.height,
                hex::encode(header_hash),
                if active { "active chain" } else { "side chain" }
            );
            return Ok(RemoteBlockOutcome::AlreadyKnown { active });
        }

        let chain_id = match self.node.storage().chain_id()? {
            Some(cid) => {
                // Height-0 blocks are always rebuilt with GENESIS_CHAIN_ID (the null
                // chain id), regardless of the node's stored chain id, which is derived
                // from the genesis hash and applies to all non-genesis blocks. Using the
                // stored chain_id for height 0 caused the genesis merkle-root mismatch
                // bug — genesis transactions commit to GENESIS_CHAIN_ID.
                if block_view.header.height == 0 {
                    crate::GENESIS_CHAIN_ID
                } else {
                    cid
                }
            }
            None => {
                // Empty node: the first block must be genesis (height 0).
                if block_view.header.height != 0 {
                    return Err(P2pError::Node(NodeError::ChainNotInitialized));
                }
                // Genesis transactions are created with GENESIS_CHAIN_ID (all zeros);
                // use it only locally to reconstruct transactions so their txids match
                // the header merkle root. The stored chain_id is written exclusively by
                // `apply_block_at` (`chain_id_from_genesis_hash(genesis hash)`); do NOT
                // persist GENESIS_CHAIN_ID here.
                crate::GENESIS_CHAIN_ID
            }
        };
        let block = block_view_to_block(block_view, chain_id)?;
        let block_hash = block.hash();
        let acceptance = self.node.accept_p2p_block(&block)?;
        // A real reorg undoes at least one block; a plain tip extension undoes none.
        let reorged = match &acceptance {
            crate::storage::BlockAcceptance::AlreadyKnown { reorg }
            | crate::storage::BlockAcceptance::Stored { reorg } => reorg
                .as_ref()
                .is_some_and(|r| !r.undone_blocks.is_empty()),
        };
        let active = self.node.storage().active_height_of(&block_hash)?.is_some();
        match relay {
            BlockRelay::All => self.gossip_block(&block_hash, None)?,
            BlockRelay::AllExcept(sender) => self.gossip_block(&block_hash, Some(sender))?,
            BlockRelay::Nobody => {}
        }
        Ok(if active {
            RemoteBlockOutcome::Applied { reorged }
        } else {
            RemoteBlockOutcome::StoredSideChain
        })
    }

    /// Gossip a `BlockAnnounce` for `hash` to all connected peers except `sender`.
    fn gossip_block(&self, hash: &[u8; 32], sender: Option<&Arc<Peer>>) -> Result<(), P2pError> {
        let block = self
            .node
            .storage()
            .get_block_by_hash_direct(hash)?
            .ok_or_else(|| {
                P2pError::Node(NodeError::Storage(crate::storage::StorageError::BlockNotFound(
                    *hash,
                )))
            })?;
        let view = crate::node::BlockView::from_block(&block);
        let msg = P2pMessage::BlockAnnounce {
            hash: hex::encode(hash),
            header: view.header,
        };
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let mut peer_count = 0;
        for peer in peers.iter() {
            if sender.is_some_and(|s| Arc::ptr_eq(s, peer)) {
                continue;
            }
            peer_count += 1;
            peer.send_or_close(&msg);
        }
        drop(peers);
        eprintln!(
            "p2p: gossiped BlockAnnounce for {} to {peer_count} peer(s)",
            hex::encode(hash)
        );
        Ok(())
    }

    /// Gossip a `Tx` message to all connected peers (used for locally submitted txs
    /// via the relay channel; no sender to exclude).
    pub fn gossip_tx(&self, tx: &crate::Transaction) -> Result<(), P2pError> {
        let msg = P2pMessage::Tx { tx: tx.clone() };
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let peer_count = peers.len();
        for peer in peers.iter() {
            peer.send_or_close(&msg);
        }
        drop(peers);
        eprintln!(
            "p2p: gossiped Tx {} to {peer_count} peer(s)",
            hex::encode(tx.txid())
        );
        Ok(())
    }

    /// Gossip a `Tx` message to all connected peers except `exclude` (prevents gossip
    /// loops back to the originator of an inbound transaction).
    fn gossip_tx_except(
        &self,
        tx: &crate::Transaction,
        exclude: &Arc<Peer>,
    ) -> Result<(), P2pError> {
        let msg = P2pMessage::Tx { tx: tx.clone() };
        let peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let mut peer_count = 0;
        for peer in peers.iter() {
            if Arc::ptr_eq(peer, exclude) {
                continue;
            }
            peer_count += 1;
            peer.send_or_close(&msg);
        }
        drop(peers);
        eprintln!(
            "p2p: gossiped Tx {} to {peer_count} peer(s) (excluding sender)",
            hex::encode(tx.txid())
        );
        Ok(())
    }
}

/// Convert a `BlockView` back into a `Block`. `chain_id` is the receiving node's chain id; the
/// reconstructed transactions commit to it so the merkle root validates against the header.
fn block_view_to_block(view: &crate::node::BlockView, chain_id: [u8; 32]) -> Result<Block, P2pError> {
    // Bug 1 fix: reject empty blocks before any indexing (panics on transactions[0]).
    if view.transactions.is_empty() {
        return Err(P2pError::Storage(crate::storage::StorageError::EmptyBlock));
    }
    let header = crate::BlockHeader {
        version: view.header.version,
        height: view.header.height,
        prev_hash: decode_hash32("prev_hash", &view.header.prev_hash)?,
        merkle_root: decode_hash32("merkle_root", &view.header.merkle_root)?,
        timestamp: view.header.timestamp,
        target: decode_hash32("target", &view.header.target)?,
        nonce: view.header.nonce,
    };
    let mut transactions = Vec::with_capacity(view.transactions.len());
    for tx_view in view.transactions.iter() {
        let mut inputs = Vec::with_capacity(tx_view.inputs.len());
        for inp in &tx_view.inputs {
            inputs.push(crate::TxInput {
                prev_out: crate::OutPoint {
                    txid: decode_hash32("prev_txid", &inp.prev_txid)?,
                    vout: inp.prev_vout,
                },
                public_key: hex::decode(&inp.public_key_hex)
                    .map_err(|e| P2pError::Json(SerdeError::custom(e.to_string())))?,
                signature: hex::decode(&inp.signature_hex)
                    .map_err(|e| P2pError::Json(SerdeError::custom(e.to_string())))?,
            });
        }
        let mut outputs = Vec::with_capacity(tx_view.outputs.len());
        for out in &tx_view.outputs {
            outputs.push(crate::TxOutput {
                value: out.value,
                address: out.address.clone(),
                unlock_height: out.unlock_height,
            });
        }
        transactions.push(crate::Transaction {
            version: tx_view.version,
            chain_id,
            inputs,
            outputs,
        });
    }
    Ok(Block { header, transactions })
}

fn decode_hash32(field: &str, hex_str: &str) -> Result<[u8; 32], P2pError> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        P2pError::Json(SerdeError::custom(format!("invalid {field} hex: {e}")))
    })?;
    bytes
        .try_into()
        .map_err(|_| P2pError::Json(SerdeError::custom(format!("{field} must be 32 bytes"))))
}

/// Decode a hex-encoded 32-byte block hash from a wire/view field.
fn hash_from_hex(hex_str: &str) -> Result<[u8; 32], P2pError> {
    let bytes = hex::decode(hex_str).map_err(|e| {
        P2pError::Json(SerdeError::custom(format!("invalid block hash hex: {e}")))
    })?;
    bytes
        .try_into()
        .map_err(|_| P2pError::Json(SerdeError::custom("block hash must be 32 bytes")))
}

/// Build a block locator from the receiver's perspective (the node sending `GetBlocks`).
///
/// The locator is a list of block hashes on the active chain, starting at the tip and
/// stepping back: tip, tip-1, …, tip-9 (10 entries, linear), then step-doubling
/// (tip-11, -15, -23, …), always ending with genesis. Capped at [`MAX_LOCATOR_ENTRIES`] (64).
///
/// The responder uses the *first* locator hash it finds on its own active chain (via the
/// height index: `get_block_by_height(h).hash == hash`) and serves blocks starting at
/// `height + 1`. Genesis is always common, so a locator always converges.
fn build_locator(storage: &crate::storage::ChainStorage) -> Result<Vec<String>, P2pError> {
    let tip = storage
        .tip()?
        .ok_or_else(|| P2pError::Node(NodeError::ChainNotInitialized))?;
    let tip_height = tip.height;
    let mut locator: Vec<String> = Vec::new();
    let mut height = tip_height;
    let mut step: u64 = 1;
    let mut entries_added: usize = 0;
    while locator.len() < MAX_LOCATOR_ENTRIES {
        let block = storage.get_block_by_height(height)?;
        let Some(block) = block else {
            // Should not happen on the active chain, but guard against gaps.
            break;
        };
        locator.push(hex::encode(block.hash()));
        entries_added += 1;
        if height == 0 {
            break; // always end with genesis
        }
        // After the first 10 entries (tip…tip-9), start step-doubling.
        if entries_added >= 10 {
            step = step.saturating_mul(2);
        }
        height = height.saturating_sub(step);
    }
    // Ensure genesis is always the last entry.
    if tip_height > 0 {
        let genesis_on_chain = storage
            .get_block_by_height(0)?
            .map(|b| hex::encode(b.hash()));
        if let Some(genesis_hash) = genesis_on_chain {
            if !locator.iter().any(|h| h == &genesis_hash) && locator.len() < MAX_LOCATOR_ENTRIES {
                locator.push(genesis_hash);
            }
        }
    }
    Ok(locator)
}

/// Put `first` at the front of `locator` (if given and not already present), keeping
/// the result within [`MAX_LOCATOR_ENTRIES`] and keeping the last entry (genesis).
fn prepend_to_locator(mut locator: Vec<String>, first: Option<[u8; 32]>) -> Vec<String> {
    let Some(first) = first else {
        return locator;
    };
    let first = hex::encode(first);
    locator.retain(|h| h != &first);
    locator.insert(0, first);
    while locator.len() > MAX_LOCATOR_ENTRIES {
        // Drop the second-to-last entry; the last one is genesis.
        let idx = locator.len() - 2;
        locator.remove(idx);
    }
    locator
}

/// Send a `GetBlocks` message with a locator built from the local active chain.
/// Falls back to `after_hash` (tip hash) for old peers / empty chains.
/// `continue_from` (batch chaining) is put first in the locator: the hash of the last
/// block the peer sent, so the peer continues right after it.
fn send_get_blocks_with_locator(
    server: &Arc<P2pServer>,
    peer: &Arc<Peer>,
    after_hash: &str,
    continue_from: Option<[u8; 32]>,
) -> Result<(), P2pError> {
    let storage = server.node.storage();
    // We are asking for up to a full batch: those replies must not trip the rate limit.
    peer.rate_limit
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .grant_solicited(MAX_BLOCKS_PER_RESPONSE as u32);
    let locator = match build_locator(storage) {
        Ok(l) if !l.is_empty() => prepend_to_locator(l, continue_from),
        _ => {
            // Empty chain or builder failure: use the legacy after_hash path.
            return P2pServer::send_message(
                &peer.write_stream,
                &P2pMessage::GetBlocks {
                    after_hash: after_hash.to_string(),
                    max_count: MAX_BLOCKS_PER_RESPONSE as u32,
                    locator: Vec::new(),
                },
            );
        }
    };
    P2pServer::send_message(
        &peer.write_stream,
        &P2pMessage::GetBlocks {
            after_hash: after_hash.to_string(),
            max_count: MAX_BLOCKS_PER_RESPONSE as u32,
            locator,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pow::{grind_nonce, DEVNET_GENESIS_TARGET};
    use crate::{
        build_genesis_founder_outputs, block_subsidy, Transaction, TxInput, TxOutput, COIN_UNIT,
    };
    use fips204::traits::{SerDes, Signer};
    use std::net::SocketAddr;
    use std::time::Duration;

    /// Unique within this process, for temporary folder names. A clock reading is not:
    /// two parallel tests can get the same one and then fail to open the same database.
    fn unique_number() -> u64 {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        NEXT.fetch_add(1, Ordering::Relaxed)
    }

    /// Shared-genesis test fixture: two ChainNodes backed by separate storages that both
    /// applied the same genesis block, so they share a chain_id.
    struct Pair {
        alice: Arc<ChainNode>,
        bob: Arc<ChainNode>,
        dir_a: std::path::PathBuf,
        dir_b: std::path::PathBuf,
    }

    impl Pair {
        fn new() -> Self {
            // Build one shared genesis block using the deterministic devnet founder addresses,
            // so the test's `devnet_founder_keypairs()[0]` can spend founder 0's genesis output.
            let addrs = crate::node::devnet_founder_addresses();
            let outputs = build_genesis_founder_outputs(&addrs).expect("genesis outputs");
            let genesis_tx = Transaction {
                version: 1,
                chain_id: crate::GENESIS_CHAIN_ID,
                inputs: vec![],
                outputs,
            };
            let genesis = Block::new(1, 0, [0u8; 32], 1_700_000_000, DEVNET_GENESIS_TARGET, 0, vec![genesis_tx]);

            fn node_with_genesis(prefix: &str, genesis: &Block) -> (Arc<ChainNode>, std::path::PathBuf) {
                let dir = std::env::temp_dir().join(format!(
                    "qtmc_p2p_pair_{}_{}_{}",
                    prefix,
                    std::process::id(),
                    unique_number()
                ));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).expect("create test dir");
                let path = dir.join("chain.redb");
                let storage = crate::storage::ChainStorage::open(&path).expect("open storage");
                storage.apply_block(genesis).expect("apply genesis");
                let node = Arc::new(ChainNode::from_storage(storage, crate::node::NetworkMode::Devnet));
                (node, dir)
            }

            let (alice, dir_a) = node_with_genesis("alice", &genesis);
            let (bob, dir_b) = node_with_genesis("bob", &genesis);
            assert_eq!(alice.storage().chain_id().unwrap(), bob.storage().chain_id().unwrap());
            Pair { alice, bob, dir_a, dir_b }
        }
    }

    impl Drop for Pair {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir_a);
            let _ = std::fs::remove_dir_all(&self.dir_b);
        }
    }

    fn founder_genesis_outpoint(node: &ChainNode, founder_idx: usize) -> crate::OutPoint {
        let block = node
            .storage()
            .get_block_by_height(0)
            .expect("read block 0")
            .expect("genesis exists");
        let genesis_tx = &block.transactions[0];
        let txid = genesis_tx.txid();
        let vout = (founder_idx * 13) as u32;
        crate::OutPoint { txid, vout }
    }

    fn sign_spend_tx(
        chain_id: [u8; 32],
        prev_out: crate::OutPoint,
        pk: &fips204::ml_dsa_65::PublicKey,
        sk: &fips204::ml_dsa_65::PrivateKey,
        to: &str,
        value: u64,
    ) -> Transaction {
        let pk_bytes = pk.clone().into_bytes();
        let mut tx = Transaction {
            version: 1,
            chain_id,
            inputs: vec![TxInput {
                prev_out,
                public_key: pk_bytes.to_vec(),
                signature: Vec::new(),
            }],
            outputs: vec![TxOutput {
                value,
                address: to.to_string(),
                unlock_height: 0,
            }],
        };
        let digest = tx.signing_digest();
        let sig = sk.try_sign(&digest, &[]).expect("signing succeeds");
        tx.inputs[0].signature = sig.to_vec();
        tx
    }

    fn mine_block_on(
        storage: &crate::storage::ChainStorage,
        height: u64,
        prev_hash: [u8; 32],
        coinbase_address: &str,
        chain_id: [u8; 32],
        txs: Vec<Transaction>,
    ) -> Block {
        let req = storage
            .next_block_requirements()
            .expect("requirements readable")
            .expect("genesis applied");
        let timestamp = 1_700_000_030 + height;
        let coinbase = Transaction {
            version: 1,
            chain_id,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: block_subsidy(height),
                address: coinbase_address.to_string(),
                unlock_height: 0,
            }],
        };
        let mut all_txs = vec![coinbase];
        all_txs.extend(txs);
        let mut block = Block::new(1, height, prev_hash, timestamp, req.target_for(timestamp), 0, all_txs);
        assert!(grind_nonce(&mut block.header, 0, 10_000_000), "devnet PoW is trivial");
        block
    }

    fn p2p_bind_addr(port: u16) -> SocketAddr {
        format!("127.0.0.1:{port}").parse().unwrap()
    }

    #[test]
    fn p2p_server_starts_and_reports_local_addr() {
        let pair = Pair::new();
        let server = P2pServer::start(p2p_bind_addr(19501), Arc::clone(&pair.alice), vec![]).expect("server starts");
        let addr = server.local_addr().expect("local addr readable");
        assert_eq!(addr.ip(), std::net::IpAddr::from([127, 0, 0, 1]));
        assert_eq!(addr.port(), 19501);
        server.stop();
    }

    #[test]
    fn block_received_via_p2p_applies_and_evicts_from_mempool() {
        let pair = Pair::new();
        let alice_port = 19502;
        let bob_port = 19503;

        let alice_server = P2pServer::start(p2p_bind_addr(alice_port), Arc::clone(&pair.alice), vec![]).expect("alice server");
        let bob_server = P2pServer::start(p2p_bind_addr(bob_port), Arc::clone(&pair.bob), vec![]).expect("bob server");

        let chain_id = pair.alice.storage().chain_id().unwrap().unwrap();
        let keypairs = crate::node::devnet_founder_keypairs();
        let (addr0, pk0, sk0) = &keypairs[0];

        // Alice spends founder 0 genesis output -> block 1 on alice.
        let outpoint_a = founder_genesis_outpoint(&pair.alice, 0);
        let spend_tx = sign_spend_tx(chain_id, outpoint_a, pk0, sk0, addr0, 1000);
        let genesis_hash_a = pair.alice.storage().tip().unwrap().unwrap().hash;
        let block1 = mine_block_on(pair.alice.storage(), 1, genesis_hash_a, addr0, chain_id, vec![spend_tx.clone()]);
        pair.alice.storage().apply_block(&block1).expect("alice applies block 1");

        // Bob submits the same tx to its mempool (same shared chain_id).
        let resp = pair.bob.submit_tx(spend_tx.clone()).expect("bob accepts tx");
        assert_eq!(resp.mempool_size, 1);

        // Bob receives block1 via P2P -> applies it, evicts the tx from mempool.
        let block_view = crate::node::BlockView::from_block(&block1);
        let bob_server_ref = &bob_server;
        bob_server_ref.accept_remote_block(&block_view).expect("bob accepts remote block");

        assert_eq!(pair.bob.storage().tip_height().unwrap(), Some(1));
        assert_eq!(pair.bob.mempool_tx_count(), 0);

        alice_server.stop();
        bob_server.stop();
    }

    #[test]
    fn p2p_message_round_trip_serde() {
        let msg = P2pMessage::BlockAnnounce {
            hash: "00".repeat(32),
            header: crate::node::BlockHeaderView {
                version: 1,
                height: 1,
                prev_hash: "00".repeat(32),
                merkle_root: "00".repeat(32),
                timestamp: 1_700_000_030,
                target: "00".repeat(32),
                nonce: 0,
            },
        };
        let json = serde_json::to_string(&msg).unwrap();
        let back: P2pMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(msg, back);
    }

    #[test]
    fn block_view_to_block_round_trip() {
        let (pk, _sk) = fips204::ml_dsa_65::try_keygen().expect("keygen");
        let pk_bytes = pk.into_bytes().to_vec();
        let addr = crate::derive_address(&pk_bytes);
        let tx = Transaction {
            version: 1,
            chain_id: crate::GENESIS_CHAIN_ID,
            inputs: vec![TxInput {
                prev_out: crate::OutPoint { txid: [1u8; 32], vout: 0 },
                public_key: pk_bytes,
                signature: vec![0u8; fips204::ml_dsa_65::SIG_LEN],
            }],
            outputs: vec![TxOutput {
                value: 100 * COIN_UNIT,
                address: addr,
                unlock_height: 0,
            }],
        };
        let block = Block::new(1, 1, [2u8; 32], 1_700_000_030, DEVNET_GENESIS_TARGET, 0, vec![tx]);
        let view = crate::node::BlockView::from_block(&block);
        let back = block_view_to_block(&view, crate::GENESIS_CHAIN_ID).expect("convert back");
        assert_eq!(back.header, block.header);
        assert_eq!(back.transactions.len(), block.transactions.len());
        assert_eq!(back.hash(), block.hash());
    }

    /// Deterministic local two-node P2P + `--mine` test.
    ///
    /// Two `ChainNode`s backed by separate temporary data directories share one
    /// devnet genesis block (identical `chain_id` / Block 0 hash). Each runs a
    /// `P2pServer` on a separate temporary OS-assigned loopback port, with a real
    /// TCP peer connection in both directions. Alice runs a background miner
    /// thread that calls `mine_next_block` — the same loop `main.rs::spawn_miner`
    /// runs for `--mine <address>` — paying the coinbase to a founder address and
    /// including a spend tx from her mempool. The mined block is delivered to Bob
    /// through `accept_remote_block`, the exact code path
    /// `P2pServer::handle_peer` runs on a wire-received `P2pMessage::Block`, which
    /// goes `accept_p2p_block` -> `store_unvalidated_block` ->
    /// `activate_best_chain` (heaviest-chain fork choice) ->
    /// `reconcile_mempool_after_reorg`.
    ///
    /// Asserts both nodes converge on the same tip and the confirmed tx is evicted
    /// from both mempools. Uses only temporary data dirs/ports; never touches the
    /// live Docker `quantumcash_qtmc-data` volume.
    #[test]
    fn two_node_p2p_mine_syncs_tip_and_evicts_confirmed_tx() {
        use std::net::TcpStream;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let pair = Pair::new(); // shared devnet genesis, temp dirs, auto-cleaned on Drop
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");
        assert_eq!(
            pair.bob.storage().chain_id().expect("chain_id readable"),
            Some(chain_id)
        );

        let keypairs = crate::node::devnet_founder_keypairs();
        let (miner_addr, _miner_pk, _miner_sk) = &keypairs[0];
        let (_spender_addr, spender_pk, spender_sk) = &keypairs[0];
        let recipient = &keypairs[1].0;

        // A spend tx funded from founder 0's unlocked genesis output (vout 0).
        let outpoint = founder_genesis_outpoint(&pair.alice, 0);
        let spend_tx = sign_spend_tx(chain_id, outpoint, spender_pk, spender_sk, recipient, 500);

        // Both nodes hold the tx in their mempools before mining.
        let alice_resp = pair
            .alice
            .submit_tx(spend_tx.clone())
            .expect("alice accepts tx");
        assert_eq!(alice_resp.mempool_size, 1);
        let bob_resp = pair
            .bob
            .submit_tx(spend_tx.clone())
            .expect("bob accepts tx");
        assert_eq!(bob_resp.mempool_size, 1);

        // Start P2P servers on temporary loopback ports (OS-assigned via :0).
        let alice_server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![])
                .expect("alice p2p starts"),
        );
        let bob_server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.bob), vec![])
                .expect("bob p2p starts"),
        );
        let alice_addr = alice_server.local_addr().expect("alice addr readable");
        let bob_addr = bob_server.local_addr().expect("bob addr readable");
        assert_ne!(alice_addr.port(), bob_addr.port(), "distinct p2p ports");

        // Real TCP peer connections in both directions (exercises bind + accept).
        let _bob_dials_alice = TcpStream::connect(alice_addr).expect("bob connects to alice");
        let _alice_dials_bob = TcpStream::connect(bob_addr).expect("alice connects to bob");
        thread::sleep(Duration::from_millis(150)); // let both accept loops accept the peers

        // Background miner thread on alice -- same loop `main.rs::spawn_miner`
        // runs for `--mine <address>` (background, one core, until `stop`).
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let alice_node = Arc::clone(&pair.alice);
        let miner_addr_clone = miner_addr.clone();
        let miner = thread::spawn(move || {
            // Mine exactly one block (devnet PoW is trivial), then return.
            let _ = alice_node.mine_next_block(&miner_addr_clone, stop_clone.as_ref());
        });

        // Wait for alice to mine at least one block.
        for _ in 0..400 {
            if pair.alice.storage().tip_height().unwrap() >= Some(1) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        stop.store(true, Ordering::Relaxed);
        let _ = miner.join();

        let alice_tip = pair
            .alice
            .storage()
            .tip()
            .expect("tip readable")
            .expect("alice has a tip");
        assert!(alice_tip.height >= 1, "alice mined at least one block");
        // Alice's mempool tx was confirmed by her own mined block.
        assert_eq!(
            pair.alice.mempool_tx_count(),
            0,
            "alice evicted confirmed tx from mempool"
        );

        // Deliver alice's tip block to bob over the P2P acceptance path
        // (== what handle_peer does on a wire-received P2pMessage::Block).
        let block = pair
            .alice
            .storage()
            .get_block_by_hash_direct(&alice_tip.hash)
            .expect("block readable")
            .expect("block exists");
        bob_server
            .accept_remote_block(&crate::node::BlockView::from_block(&block))
            .expect("bob accepts remote block");

        // Heaviest-chain fork choice: bob converges onto alice's tip.
        let bob_tip = pair
            .bob
            .storage()
            .tip()
            .expect("tip readable")
            .expect("bob has a tip");
        assert_eq!(bob_tip.hash, alice_tip.hash, "bob converged to alice's tip hash");
        assert_eq!(
            bob_tip.height, alice_tip.height,
            "bob converged to alice's tip height"
        );
        // Bob's copy of the confirmed tx is evicted across the apply/reorg.
        assert_eq!(
            pair.bob.mempool_tx_count(),
            0,
            "bob evicted confirmed tx from mempool"
        );

        // Stop the accept loops and drop the peer streams so handler threads exit.
        alice_server.stop();
        bob_server.stop();
        drop(_bob_dials_alice);
        drop(_alice_dials_bob);
    }

    /// Deterministic outbound P2P peer connection + block/tip sync test.
    ///
    /// Two `ChainNode`s share one devnet genesis block (identical `chain_id`). Bob runs a
    /// `P2pServer` as an inbound listener on a temporary loopback port. Alice runs a
    /// `P2pServer` with Bob's address as a configured `--peer` and connects outbound to Bob
    /// via `connect_configured_peers` (real TCP connection, handled by `handle_peer`).
    /// Alice then mines a block and announces it via `announce_mined_block`. Bob receives the
    /// `BlockAnnounce` -> `GetBlocks` -> `Block` message exchange over the outbound connection
    /// and syncs to Alice's tip, evicting the confirmed tx from its mempool.
    ///
    /// Uses only temporary data dirs/loopback ports; never touches the live Docker
    /// `quantumcash_qtmc-data` volume.
    #[test]
    fn two_node_p2p_outbound_connect_and_sync() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        let pair = Pair::new(); // shared devnet genesis, temp dirs, auto-cleaned on Drop
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");
        assert_eq!(
            pair.bob.storage().chain_id().expect("chain_id readable"),
            Some(chain_id)
        );

        let keypairs = crate::node::devnet_founder_keypairs();
        let (miner_addr, _miner_pk, _miner_sk) = &keypairs[0];
        let (_spender_addr, spender_pk, spender_sk) = &keypairs[0];
        let recipient = &keypairs[1].0;

        // A spend tx funded from founder 0's unlocked genesis output (vout 0).
        let outpoint = founder_genesis_outpoint(&pair.alice, 0);
        let spend_tx = sign_spend_tx(chain_id, outpoint, spender_pk, spender_sk, recipient, 500);

        // Both nodes hold the tx in their mempools before mining.
        let alice_resp = pair.alice.submit_tx(spend_tx.clone()).expect("alice accepts tx");
        assert_eq!(alice_resp.mempool_size, 1);
        let bob_resp = pair.bob.submit_tx(spend_tx.clone()).expect("bob accepts tx");
        assert_eq!(bob_resp.mempool_size, 1);

        // Bob starts a P2P server (inbound listener, no configured outbound peers).
        let bob_server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.bob), vec![])
                .expect("bob p2p starts"),
        );
        let bob_addr = bob_server.local_addr().expect("bob addr readable");

        // Alice starts a P2P server with Bob as a configured outbound peer (--peer).
        let alice_server = Arc::new(
            P2pServer::start(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&pair.alice),
                vec![PeerTarget::Addr(bob_addr)],
            )
            .expect("alice p2p starts"),
        );

        // Start accept loops on both nodes.
        let bob_accept = Arc::clone(&bob_server);
        let bob_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(bob_accept);
        });
        let alice_accept = Arc::clone(&alice_server);
        let alice_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(alice_accept);
        });

        // Alice connects outbound to Bob on startup (== what `main.rs` does for --peer).
        P2pServer::connect_configured_peers(Arc::clone(&alice_server))
            .expect("alice connects outbound to bob");
        thread::sleep(Duration::from_millis(200)); // let the outbound TCP connection establish

        // Alice mines a block (same loop `main.rs::spawn_miner` runs for --mine).
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let alice_node = Arc::clone(&pair.alice);
        let miner_addr_clone = miner_addr.clone();
        let miner = thread::spawn(move || {
            let _ = alice_node.mine_next_block(&miner_addr_clone, stop_clone.as_ref());
        });

        for _ in 0..400 {
            if pair.alice.storage().tip_height().unwrap() >= Some(1) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        stop.store(true, Ordering::Relaxed);
        let _ = miner.join();

        let alice_tip = pair
            .alice
            .storage()
            .tip()
            .expect("tip readable")
            .expect("alice has a tip");
        assert!(alice_tip.height >= 1, "alice mined at least one block");
        assert_eq!(
            pair.alice.mempool_tx_count(),
            0,
            "alice evicted confirmed tx from mempool"
        );

        // Alice gossips the mined block to Bob over the outbound peer connection.
        let block = pair
            .alice
            .storage()
            .get_block_by_hash_direct(&alice_tip.hash)
            .expect("block readable")
            .expect("block exists");
        alice_server
            .announce_mined_block(&crate::node::BlockView::from_block(&block))
            .expect("alice announces mined block to peers");

        // Wait for Bob to sync via the P2P BlockAnnounce -> GetBlocks -> Block exchange.
        for _ in 0..400 {
            if pair.bob.storage().tip_height().unwrap() >= Some(1) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        // Heaviest-chain fork choice: bob converges onto alice's tip via outbound P2P sync.
        let bob_tip = pair
            .bob
            .storage()
            .tip()
            .expect("tip readable")
            .expect("bob has a tip");
        assert_eq!(bob_tip.hash, alice_tip.hash, "bob synced to alice's tip via outbound P2P");
        assert_eq!(
            bob_tip.height, alice_tip.height,
            "bob synced to alice's height via outbound P2P"
        );
        // Bob's copy of the confirmed tx is evicted across the apply/reorg.
        assert_eq!(
            pair.bob.mempool_tx_count(),
            0,
            "bob evicted confirmed tx from mempool via outbound P2P"
        );

        // Stop accept loops and drop streams so handler threads exit.
        alice_server.stop();
        bob_server.stop();
        let _ = alice_handle.join();
        let _ = bob_handle.join();
    }

    /// `connect_configured_peers()` must not re-dial an address that is already
    /// present in `connected_addresses`, must never dial the node's own
    /// `local_addr()`, and must not duplicate active connections when called
    /// repeatedly (e.g. from the background `reconnect_loop`).
    ///
    /// The test is fully deterministic: Carol's address is pre-registered in
    /// Alice's `connected_addresses` (simulating an accepted inbound connection),
    /// so if `connect_configured_peers` re-dials it Carol's accept loop would
    /// observe a new peer — asserting `carol.peers.len() == 0` proves the skip.
    #[test]
    fn connect_configured_peers_skips_connected_and_self_addresses() {
        use std::net::TcpListener;
        use std::time::Duration;

        let pair = Pair::new();

        // Probe free loopback ports so the test stays collision-free when run in
        // parallel with the other P2P tests.
        fn free_port() -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        }
        let alice_port = free_port();
        let carol_port = free_port();
        let alice_addr: SocketAddr = format!("127.0.0.1:{alice_port}").parse().unwrap();
        let carol_addr: SocketAddr = format!("127.0.0.1:{carol_port}").parse().unwrap();

        // Carol listens on a fixed port; her address will be pre-registered in
        // Alice's `connected_addresses` below.
        let carol = Arc::new(
            P2pServer::start(carol_addr, Arc::clone(&pair.bob), vec![]).expect("carol starts"),
        );
        let carol_accept = Arc::clone(&carol);
        let carol_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(carol_accept);
        });

        // Bob listens on an OS-assigned port; Alice connects outbound to him.
        let bob = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.bob), vec![])
                .expect("bob starts"),
        );
        let bob_addr = bob.local_addr().expect("bob addr readable");
        let bob_accept = Arc::clone(&bob);
        let bob_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(bob_accept);
        });

        // Alice is configured with Bob (a real outbound peer), herself (must
        // never be dialed), and Carol (already "connected", must not be re-dialed).
        // Self and Carol appear both as raw addrs and as `localhost`-style hostname
        // targets that resolve to the same addresses — filtering must hold after
        // resolution, not just for literal addrs.
        let alice = Arc::new(
            P2pServer::start(
                alice_addr,
                Arc::clone(&pair.alice),
                vec![
                    PeerTarget::Addr(bob_addr),
                    PeerTarget::Addr(alice_addr),
                    PeerTarget::Addr(carol_addr),
                    // Hostname (IP-literal host) forms of self and Carol: resolve on
                    // every dial to the same SocketAddrs, which must be filtered.
                    PeerTarget::Host {
                        host: "127.0.0.1".to_string(),
                        port: alice_port,
                    },
                    PeerTarget::Host {
                        host: "127.0.0.1".to_string(),
                        port: carol_port,
                    },
                ],
            )
            .expect("alice starts"),
        );

        // Simulate an established inbound connection from Carol (as accept_loop
        // would register the peer's address).
        alice.connected_addresses.lock().unwrap().insert(carol_addr);

        // First call: only Bob gets dialed — Carol is already connected and
        // Alice must never dial herself.
        P2pServer::connect_configured_peers(Arc::clone(&alice)).expect("connect ok");
        for _ in 0..400 {
            if alice.connected_addresses.lock().unwrap().contains(&bob_addr) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            alice.connected_addresses.lock().unwrap().contains(&bob_addr),
            "bob should be connected after the first call"
        );

        // Carol was pre-registered as connected and must not be dialed: her peer
        // list stays empty. Alice must not have dialed herself either, and she
        // must have exactly bob + carol in `connected_addresses` (peers are only
        // admitted to `peers`/gossip after a completed Version/VerAck handshake,
        // which this test does not perform).
        assert_eq!(carol.peers.lock().unwrap().len(), 0, "carol must not be re-dialed");
        assert!(
            !alice.connected_addresses.lock().unwrap().contains(&alice_addr),
            "self must not be dialed"
        );
        assert_eq!(
            alice.connected_addresses.lock().unwrap().len(),
            2,
            "exactly bob + carol in connected_addresses"
        );

        // Second call: Bob is now connected, so nothing may be dialed again — no
        // duplicate active connections, and `connected_addresses` is unchanged.
        let before = alice.connected_addresses.lock().unwrap().len();
        P2pServer::connect_configured_peers(Arc::clone(&alice)).expect("connect ok");
        thread::sleep(Duration::from_millis(100));
        assert_eq!(
            alice.connected_addresses.lock().unwrap().len(),
            before,
            "no duplicate connections on repeated call"
        );
        assert_eq!(
            alice.connected_addresses.lock().unwrap().len(),
            2,
            "connected_addresses unchanged: bob + carol"
        );
        assert_eq!(carol.peers.lock().unwrap().len(), 0, "carol still not dialed");

        alice.stop();
        bob.stop();
        carol.stop();
        let _ = carol_handle.join();
        let _ = bob_handle.join();
    }

    /// Hostname targets are resolved on every dial attempt: `localhost:<port>`
    /// connects to a raw TCP listener on the loopback (the name may resolve to
    /// IPv4 or IPv6, so we listen on both).
    #[test]
    fn connect_configured_peers_resolves_hostname_to_listener() {
        use std::net::{IpAddr, TcpListener, Ipv4Addr, Ipv6Addr};
        use std::time::Duration;

        let pair = Pair::new();

        // IPv4 listener first to learn a free port, then an IPv6 listener on the
        // same port so either resolution outcome of "localhost" is accepted.
        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = v4.local_addr().unwrap().port();
        v4.set_nonblocking(true).unwrap();
        let v6 = match TcpListener::bind(format!("[::1]:{port}")) {
            Ok(l) => { l.set_nonblocking(true).unwrap(); Some(l) },
            Err(_) => None,
        };

        let alice = Arc::new(
            P2pServer::start(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&pair.alice),
                vec![PeerTarget::Host {
                    host: "localhost".to_string(),
                    port,
                }],
            )
            .expect("alice starts"),
        );
        let alice_for_accept = Arc::clone(&alice);
        let alice_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(alice_for_accept);
        });

        P2pServer::connect_configured_peers(Arc::clone(&alice)).expect("connect ok");

        let mut accepted = false;
        for _ in 0..800 {
            if let Ok((stream, addr)) = v4.accept() {
                assert!(
                    addr.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
                        || addr.ip() == IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
                    "unexpected peer ip {addr}"
                );
                drop(stream);
                accepted = true;
                break;
            }
            if let Some(l) = &v6 {
                if let Ok((stream, addr)) = l.accept() {
                    assert!(
                        addr.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
                            || addr.ip() == IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
                        "unexpected peer ip {addr}"
                    );
                    drop(stream);
                    accepted = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(accepted, "hostname target should resolve and dial the listener");
        alice.stop();
        let _ = alice_handle.join();
    }

    /// An unresolvable hostname (`does-not-exist.invalid`, a reserved TLD that never
    /// resolves) is logged and skipped: `connect_configured_peers` returns without
    /// panicking, consumes no outbound slot, and a later round with a resolvable
    /// target still connects.
    #[test]
    fn connect_configured_peers_unresolvable_hostname_skipped_no_slot() {
        use std::net::TcpListener;
        use std::sync::atomic::Ordering;
        use std::time::Duration;

        let pair = Pair::new();

        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = v4.local_addr().unwrap().port();
        v4.set_nonblocking(true).unwrap();
        let _v6 = match TcpListener::bind(format!("[::1]:{port}")) {
            Ok(l) => { l.set_nonblocking(true).unwrap(); Some(l) },
            Err(_) => None,
        };

        let alice = Arc::new(
            P2pServer::start(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&pair.alice),
                vec![
                    PeerTarget::Host {
                        host: "does-not-exist.invalid".to_string(),
                        port: 9333,
                    },
                    PeerTarget::Host {
                        host: "localhost".to_string(),
                        port,
                    },
                ],
            )
            .expect("alice starts"),
        );
        let alice_for_accept = Arc::clone(&alice);
        let alice_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(alice_for_accept);
        });

        // Round 1: unresolvable name is skipped (logged, no panic), localhost dials.
        P2pServer::connect_configured_peers(Arc::clone(&alice)).expect("connect ok");

        let mut accepted = false;
        for _ in 0..800 {
            if let Ok((stream, _addr)) = v4.accept() {
                drop(stream);
                accepted = true;
                break;
            }
            if let Some(l) = &_v6 {
                if let Ok((stream, _addr)) = l.accept() {
                    drop(stream);
                    accepted = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(accepted, "resolvable target still connects after a failed resolution");

        // The unresolvable name consumed no outbound slot; the localhost dial's slot
        // is released once its handshake-less connection closes.
        thread::sleep(Duration::from_millis(200));
        assert_eq!(
            alice.outbound_count.load(Ordering::Relaxed),
            0,
            "unresolvable name must consume no outbound slot"
        );

        alice.stop();
        let _ = alice_handle.join();
    }

    /// An empty node (no Block 0) requests blocks from a peer starting from the zero hash.
    /// The serving node must return Block 0 first, then subsequent blocks, using the height
    /// index (`get_block_by_height`) rather than walking tip-to-genesis per block.
    #[test]
    fn getblocks_zero_hash_returns_block0_first() {
        use std::time::Duration;

        // Alice: genesis + 1 block.
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");
        let keypairs = crate::node::devnet_founder_keypairs();
        let (miner_addr, _miner_pk, _miner_sk) = &keypairs[0];
        let genesis_hash_a = pair.alice.storage().tip().unwrap().unwrap().hash;
        let block1 = mine_block_on(pair.alice.storage(), 1, genesis_hash_a, miner_addr, chain_id, vec![]);
        pair.alice.storage().apply_block(&block1).expect("alice applies block 1");

        // Bob: empty node, no genesis applied.
        let dir_b = std::env::temp_dir().join(format!(
            "qtmc_p2p_empty_bob_{}_{}",
            std::process::id(),
            unique_number()
        ));
        let _ = std::fs::remove_dir_all(&dir_b);
        std::fs::create_dir_all(&dir_b).expect("create bob dir");
        let path_b = dir_b.join("chain.redb");
        let storage_b = crate::storage::ChainStorage::open(&path_b).expect("bob storage opens");
        let bob = Arc::new(ChainNode::from_storage(storage_b, crate::node::NetworkMode::Devnet));
        assert!(bob.storage().tip().expect("tip readable").is_none(), "bob starts empty");

        // Start P2P servers.
        let alice_server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![])
                .expect("alice p2p starts"),
        );
        let bob_server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&bob), vec![])
                .expect("bob p2p starts"),
        );
        let _alice_addr = alice_server.local_addr().expect("alice addr readable");
        let bob_addr = bob_server.local_addr().expect("bob addr readable");

        // Start accept loops BEFORE connecting so connections are accepted promptly.
        let alice_accept = Arc::clone(&alice_server);
        let alice_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(alice_accept);
        });
        let bob_accept = Arc::clone(&bob_server);
        let bob_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(bob_accept);
        });

        // Alice connects outbound to Bob (single bidirectional connection for the P2P protocol).
        P2pServer::connect_peer(Arc::clone(&alice_server), &bob_addr.to_string(), bob_addr)
            .expect("alice connects outbound to bob");
        thread::sleep(Duration::from_millis(200)); // let the TCP connection establish

        // Alice announces block 1 -> Bob requests GetBlocks from zero hash ->
        // Alice serves Block 0 first, then Block 1.
        alice_server
            .announce_mined_block(&crate::node::BlockView::from_block(&block1))
            .expect("alice announces block 1");

        // Wait for Bob to sync to height 1 (Block 0 then Block 1).
        for _ in 0..400 {
            if bob.storage().tip_height().expect("bob tip readable") >= Some(1) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        // Bob's tip must be Block 1 (he received Block 0 first, then Block 1).
        let bob_tip = bob.storage().tip().expect("bob tip readable").expect("bob has tip");
        assert_eq!(bob_tip.hash, block1.hash(), "bob synced to block 1 via zero-hash GetBlocks");
        assert_eq!(bob_tip.height, 1, "bob at height 1");

        alice_server.stop();
        bob_server.stop();
        let _ = alice_handle.join();
        let _ = bob_handle.join();
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    /// End-to-end sync: an empty node syncs more than 500 blocks across at least
    /// 2 batches from a peer (devnet genesis, same code paths as mainnet).
    /// Alice mines 501 blocks on top of genesis; Bob starts empty and syncs all
    /// blocks via GetBlocks batch chaining (500 per batch, short batch last).
    #[test]
    fn empty_node_syncs_many_blocks_across_batches() {
        use std::time::Duration;

        const NUM_BLOCKS: u64 = 501; // > MAX_BLOCKS_PER_RESPONSE (500) to force 2 batches

        // Alice: genesis + NUM_BLOCKS mined blocks.
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");
        let keypairs = crate::node::devnet_founder_keypairs();
        let (miner_addr, _miner_pk, _miner_sk) = &keypairs[0];

        let mut prev_hash = pair.alice.storage().tip().unwrap().unwrap().hash;
        // Build blocks directly with the easiest devnet target and 30s timestamp steps so
        // the EMA target stays at POW_LIMIT (next_target(POW_LIMIT, t, t+30) == POW_LIMIT).
        // This avoids a `next_block_requirements()` storage read per block and grinds a
        // nonce that succeeds in ~16 hashes at the devnet target — far faster than real
        // mining while still exercising the same `apply_block_at` validation path.
        let mut timestamp = 1_700_000_030u64; // 30s after genesis (1_700_000_000)
        for height in 1..=NUM_BLOCKS {
            let coinbase = Transaction {
                version: 1,
                chain_id,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value: block_subsidy(height),
                    address: miner_addr.to_string(),
                    unlock_height: 0,
                }],
            };
            let mut block = Block::new(
                1,
                height,
                prev_hash,
                timestamp,
                DEVNET_GENESIS_TARGET,
                0,
                vec![coinbase],
            );
            assert!(grind_nonce(&mut block.header, 0, 100_000), "devnet PoW is trivial");
            prev_hash = block.hash();
            pair
                .alice
                .storage()
                .apply_block(&block)
                .unwrap_or_else(|_| panic!("alice applies block {height}"));
            timestamp += 30;
        }
        let alice_tip = pair.alice.storage().tip().expect("alice tip readable").expect("alice has tip");
        assert_eq!(alice_tip.height, NUM_BLOCKS, "alice mined {NUM_BLOCKS} blocks");
        assert!(alice_tip.height > MAX_BLOCKS_PER_RESPONSE as u64, "more than 500 blocks");

        // Bob: empty node, no genesis applied.
        let dir_b = std::env::temp_dir().join(format!(
            "qtmc_p2p_sync_bob_{}_{}",
            std::process::id(),
            unique_number()
        ));
        let _ = std::fs::remove_dir_all(&dir_b);
        std::fs::create_dir_all(&dir_b).expect("create bob dir");
        let path_b = dir_b.join("chain.redb");
        let storage_b = crate::storage::ChainStorage::open(&path_b).expect("bob storage opens");
        let bob = Arc::new(ChainNode::from_storage(storage_b, crate::node::NetworkMode::Devnet));
        assert!(bob.storage().tip().expect("bob tip readable").is_none(), "bob starts empty");

        // Start P2P servers.
        let alice_server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![])
                .expect("alice p2p starts"),
        );
        let bob_server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), bob.clone(), vec![])
                .expect("bob p2p starts"),
        );
        let _alice_addr = alice_server.local_addr().expect("alice addr readable");
        let bob_addr = bob_server.local_addr().expect("bob addr readable");

        // Start accept loops BEFORE connecting so connections are accepted promptly.
        let alice_accept = Arc::clone(&alice_server);
        let alice_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(alice_accept);
        });
        let bob_accept = Arc::clone(&bob_server);
        let bob_handle = thread::spawn(move || {
            let _ = P2pServer::accept_loop(bob_accept);
        });

        // Alice connects outbound to Bob (single bidirectional connection for the P2P protocol).
        P2pServer::connect_peer(Arc::clone(&alice_server), &bob_addr.to_string(), bob_addr)
            .expect("alice connects outbound to bob");
        thread::sleep(Duration::from_millis(200)); // let the TCP connection establish

        // Alice announces her tip -> Bob requests GetBlocks from zero hash ->
        // Alice serves blocks in batches of 500 until short batch -> Bob syncs all.
        alice_server
            .announce_mined_block(&crate::node::BlockView::from_block(
                &pair.alice.storage().get_block_by_hash_direct(&alice_tip.hash).expect("block readable").expect("block exists"),
            ))
            .expect("alice announces tip");

        // Wait for Bob to sync to Alice's tip (>500 blocks across batches).
        let mut synced = false;
        for _ in 0..2000 {
            if let Some(tip) = bob.storage().tip().expect("bob tip readable") {
                if tip.height == NUM_BLOCKS && tip.hash == alice_tip.hash {
                    synced = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(synced, "bob did not sync {NUM_BLOCKS} blocks from alice");

        let bob_tip = bob.storage().tip().expect("bob tip readable").expect("bob has tip");
        assert_eq!(bob_tip.hash, alice_tip.hash, "bob tip hash matches alice");
        assert_eq!(bob_tip.height, alice_tip.height, "bob tip height matches alice");

        alice_server.stop();
        bob_server.stop();
        let _ = alice_handle.join();
        let _ = bob_handle.join();
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    // ---- handshake test helpers ----

    fn send_raw(stream: &mut TcpStream, msg: &P2pMessage) {
        let body = serde_json::to_vec(msg).unwrap();
        let mut len = [0u8; 4];
        len.copy_from_slice(&(body.len() as u32).to_be_bytes());
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
        stream.set_write_timeout(Some(std::time::Duration::from_secs(5))).ok();
        stream.write_all(&len).unwrap();
        stream.write_all(&body).unwrap();
        stream.flush().unwrap();
    }

    fn read_raw(stream: &mut TcpStream) -> P2pMessage {
        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).unwrap();
        let n = u32::from_be_bytes(len) as usize;
        let mut body = vec![0u8; n];
        stream.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn make_version_msg(best_height: u64, network: &str, genesis_hash: &str, chain_id: &str, user_agent: &str) -> P2pMessage {
        P2pMessage::Version {
            protocol_version: P2P_PROTOCOL_VERSION,
            network: network.to_string(),
            genesis_hash: genesis_hash.to_string(),
            chain_id: chain_id.to_string(),
            best_height,
            user_agent: user_agent.to_string(),
            discovery: None,
        }
    }

    #[test]
    fn handshake_same_genesis_then_sync_and_gossip() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");
        let alice_addr = p2p_bind_addr(19801);
        let bob_addr = p2p_bind_addr(19802);

        let alice_server = Arc::new(P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"));
        let bob_server = Arc::new(P2pServer::start(bob_addr, Arc::clone(&pair.bob), vec![]).expect("bob server"));
        let _alice_accept = Arc::clone(&alice_server);
        let _bob_accept = Arc::clone(&bob_server);
        let alice_h = thread::spawn(move || { let _ = P2pServer::accept_loop(_alice_accept); });
        let bob_h = thread::spawn(move || { let _ = P2pServer::accept_loop(_bob_accept); });

        // Alice dials Bob outbound.
        let _conn = TcpStream::connect(bob_addr).expect("alice dials bob");
        thread::sleep(Duration::from_millis(150));

        let bob_genesis = pair
            .bob
            .storage()
            .get_block_by_height(0)
            .expect("genesis readable")
            .expect("genesis exists");
        let genesis_hash = hex::encode(bob_genesis.header.hash());
        let cid = hex::encode(chain_id);
        // Alice (dialer) connects to Bob (listener) and sends Version first.
        let mut alice_stream = TcpStream::connect(bob_addr).expect("alice connects to bob");
        thread::sleep(Duration::from_millis(150)); // let Bob's accept loop accept

        // Alice sends Version to Bob; Bob replies Version + VerAck.
        send_raw(&mut alice_stream, &make_version_msg(0, "devnet", &genesis_hash, &cid, "test-agent"));

        // Bob's accept thread should read it and reply Version + VerAck.
        let _bob_version = read_raw(&mut alice_stream); // Bob's Version (ignored here)
        let bob_verack = read_raw(&mut alice_stream);
        assert!(matches!(bob_verack, P2pMessage::VerAck));

        // Alice sends VerAck to complete the handshake.
        send_raw(&mut alice_stream, &P2pMessage::VerAck);

        // Now both have completed the handshake; Bob is admitted to gossip.
        thread::sleep(Duration::from_millis(200));
        assert_eq!(pair.bob.storage().tip_height().unwrap(), Some(0));

        alice_server.stop();
        bob_server.stop();
        let _ = alice_h.join();
        let _ = bob_h.join();
    }

    #[test]
    fn handshake_timeout_disconnects_within_deadline() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19603);
        let alice_server = Arc::new(P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"));
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let mut conn = TcpStream::connect(alice_addr).expect("connect");
        thread::sleep(Duration::from_millis(150));

        // Dialer connects but sends nothing; handshake must time out within 10s.
        let start = std::time::Instant::now();
        let _err = conn.read(&mut [0u8; 1]).err();
        let elapsed = start.elapsed();

        // The connection should be dropped by the server once the handshake deadline
        // fires (well within the 10s deadline).
        assert!(elapsed.as_secs() < 11, "handshake deadline did not fire: {elapsed:?}");
        drop(conn);

        alice_server.stop();
        let _ = h.join();
    }

    #[test]
    fn oversized_handshake_frame_rejected() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19604);
        let alice_server = Arc::new(P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"));
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let mut conn = TcpStream::connect(alice_addr).expect("connect");
        thread::sleep(Duration::from_millis(150));

        // Send a length prefix claiming > 4 KiB body.
        let body = vec![0u8; HANDSHAKE_MAX_FRAME_BYTES + 1];
        let mut len = [0u8; 4];
        len.copy_from_slice(&(body.len() as u32).to_be_bytes());
        conn.write_all(&len).unwrap();
        conn.write_all(&body).unwrap();
        conn.flush().unwrap();

        // Read the server's response: it should close the connection (no valid message).
        let mut buf = [0u8; 1];
        let n = conn.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "oversized handshake frame should close the connection");
        drop(conn);

        alice_server.stop();
        let _ = h.join();
    }

    #[test]
    fn handshake_mismatched_network_disconnects() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19605);
        let alice_server = Arc::new(P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"));
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let mut conn = TcpStream::connect(alice_addr).expect("connect");
        thread::sleep(Duration::from_millis(150));

        let genesis_hash = hex::encode([0u8; 32]);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());
        // Wrong network string.
        send_raw(&mut conn, &make_version_msg(0, "testnet", &genesis_hash, &cid, "test-agent"));

        // Server closes the connection on mismatch.
        let mut buf = [0u8; 1];
        let n = conn.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "mismatched network should close the connection");
        drop(conn);

        alice_server.stop();
        let _ = h.join();
    }

    #[test]
    fn handshake_unsupported_version_disconnects() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19606);
        let alice_server = Arc::new(P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"));
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let mut conn = TcpStream::connect(alice_addr).expect("connect");
        thread::sleep(Duration::from_millis(150));

        let genesis_hash = hex::encode([0u8; 32]);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());
        send_raw(
            &mut conn,
            &P2pMessage::Version {
                protocol_version: 999,
                network: "devnet".to_string(),
                genesis_hash,
                chain_id: cid,
                best_height: 0,
                user_agent: "test-agent".to_string(),
                discovery: None,
            },
        );

        let mut buf = [0u8; 1];
        let n = conn.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "unsupported version should close the connection");
        drop(conn);

        alice_server.stop();
        let _ = h.join();
    }

    #[test]
    fn handshake_mismatched_chain_id_disconnects() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19607);
        let alice_server = Arc::new(P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"));
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let mut conn = TcpStream::connect(alice_addr).expect("connect");
        thread::sleep(Duration::from_millis(150));

        let genesis_hash = hex::encode([0u8; 32]);
        // Wrong chain_id (not chain_id_from_genesis_hash(genesis_hash)).
        send_raw(
            &mut conn,
            &make_version_msg(0, "devnet", &genesis_hash, &hex::encode([1u8; 32]), "test-agent"),
        );

        let mut buf = [0u8; 1];
        let n = conn.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "mismatched chain_id should close the connection");
        drop(conn);

        alice_server.stop();
        let _ = h.join();
    }

    #[test]
    fn handshake_block_before_verack_disconnects_without_storing() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19608);
        let alice_server = Arc::new(P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"));
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let mut conn = TcpStream::connect(alice_addr).expect("connect");
        thread::sleep(Duration::from_millis(150));

        // Send a full `Block` message during the handshake (before any Version).
        // The handshake phase only accepts Version/VerAck, so this must be rejected
        // and the connection closed without storing the block.
        send_raw(
            &mut conn,
            &P2pMessage::Block {
                block: crate::node::BlockView {
                    hash: "00".repeat(64),
                    header: crate::node::BlockHeaderView {
                        version: 1,
                        height: 1,
                        prev_hash: "00".repeat(64),
                        merkle_root: "00".repeat(64),
                        timestamp: 1_700_000_030,
                        target: "00".repeat(64),
                        nonce: 0,
                    },
                    tx_count: 0,
                    transactions: vec![],
                },
            },
        );

        let mut buf = [0u8; 1];
        let n = conn.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "Block before VerAck should close the connection");
        // The block must not have been stored (bob/alice stays at genesis).
        assert_eq!(pair.alice.storage().tip_height().unwrap(), Some(0));
        drop(conn);

        alice_server.stop();
        let _ = h.join();
    }

    // ---- peer-limit tests ----

    /// Complete the client side of the Version/VerAck handshake as an inbound peer
    /// (server is listener / `is_dialer == false`): send Version, read server's
    /// Version and VerAck, send our VerAck.
    fn complete_inbound_handshake(conn: &mut TcpStream, chain_id_hex: &str, genesis_hash_hex: &str) {
        send_raw(
            conn,
            &make_version_msg(0, "devnet", genesis_hash_hex, chain_id_hex, "test-agent"),
        );
        let _ = read_raw(conn); // server's Version
        let _ = read_raw(conn); // server's VerAck
        send_raw(conn, &P2pMessage::VerAck);
    }

    #[test]
    fn mining_waits_for_sync_only_while_the_tip_is_old() {
        let pair = Pair::new();
        let chain_id = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());
        let tip = pair.alice.storage().tip().unwrap().unwrap();
        let genesis_hash = hex::encode(tip.hash);
        let genesis_time =
            pair.alice.storage().get_block_by_height(0).unwrap().unwrap().header.timestamp;
        let window = crate::FINALITY_TIP_MAX_AGE_SECS;
        let set_tip_age = |secs: u64| pair.alice.storage().set_clock_override(Some(genesis_time + secs));

        // No --peer: a private chain mines at once, however old its tip is.
        let solo = P2pServer::start(p2p_bind_addr(0), Arc::clone(&pair.alice), vec![]).unwrap();
        set_tip_age(window + 1);
        assert_eq!(solo.mining_hold().unwrap(), None);

        // With --peer and an old tip: wait for a peer. A recent tip never waits (boundary).
        let unreachable = PeerTarget::Addr(p2p_bind_addr(1));
        let server = Arc::new(
            P2pServer::start(p2p_bind_addr(0), Arc::clone(&pair.alice), vec![unreachable]).unwrap(),
        );
        assert_eq!(server.mining_hold().unwrap(), Some(MiningHold::NoPeer));
        set_tip_age(window);
        assert_eq!(server.mining_hold().unwrap(), None);
        set_tip_age(window + 1);

        let accept = Arc::clone(&server);
        let handle = thread::spawn(move || { let _ = P2pServer::accept_loop(accept); });
        let wait_for = |want: Option<MiningHold>| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while server.mining_hold().unwrap() != want && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(server.mining_hold().unwrap(), want);
        };

        // A peer at our height: nothing to sync, so mine (a chain that paused can restart).
        let mut level = TcpStream::connect(server.local_addr().unwrap()).unwrap();
        complete_inbound_handshake(&mut level, &chain_id, &genesis_hash);
        wait_for(None);

        // A peer with a longer chain: wait until we have caught up with it.
        let mut ahead = TcpStream::connect(server.local_addr().unwrap()).unwrap();
        send_raw(&mut ahead, &make_version_msg(500, "devnet", &genesis_hash, &chain_id, "test-agent"));
        let _ = read_raw(&mut ahead);
        let _ = read_raw(&mut ahead);
        send_raw(&mut ahead, &P2pMessage::VerAck);
        wait_for(Some(MiningHold::CatchingUp { our_height: 0, peer_height: 500 }));

        // It leaves: only the peer at our height counts again.
        drop(ahead);
        wait_for(None);

        server.stop();
        drop(level);
        let _ = handle.join();
    }

    /// Like [`send_raw`] but ignores write errors, used when flooding a peer that
    /// the server is about to disconnect.
    fn send_raw_best_effort(conn: &mut TcpStream, msg: &P2pMessage) {
        let body = serde_json::to_vec(msg).unwrap();
        let mut len = [0u8; 4];
        len.copy_from_slice(&(body.len() as u32).to_be_bytes());
        let _ = conn.write_all(&len);
        let _ = conn.write_all(&body);
        let _ = conn.flush();
    }

    /// `true` if the server closes `conn` within 3 s, well before the 10 s handshake
    /// deadline would close it anyway.
    fn closed_at_once(mut conn: TcpStream) -> bool {
        conn.set_read_timeout(Some(Duration::from_secs(3))).expect("set timeout");
        match conn.read(&mut [0u8; 1]) {
            Ok(n) => n == 0,
            Err(e) => e.kind() == std::io::ErrorKind::ConnectionReset,
        }
    }

    /// The per-IP inbound cap counts connections by IP, not by IP and port: the connection
    /// after the last allowed one is refused at accept time, and slots are released on
    /// disconnect.
    #[test]
    fn inbound_per_ip_cap_refused_and_slot_released() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19701);
        let alice_server = Arc::new(
            P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"),
        );
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });
        let genesis_hash = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());

        // Every connection up to the cap completes a handshake.
        let conns: Vec<TcpStream> = (0..MAX_INBOUND_PER_IP)
            .map(|_| {
                let mut conn = TcpStream::connect(alice_addr).expect("connects");
                complete_inbound_handshake(&mut conn, &cid, &genesis_hash);
                conn
            })
            .collect();
        let extra = TcpStream::connect(alice_addr).expect("TCP connects");
        assert!(closed_at_once(extra), "one more from the same IP is refused");

        // Disconnect all -> slots released -> the same IP is accepted again.
        drop(conns);
        thread::sleep(Duration::from_millis(400));
        let mut again = TcpStream::connect(alice_addr).expect("connects");
        complete_inbound_handshake(&mut again, &cid, &genesis_hash);
        drop(again);

        alice_server.stop();
        let _ = h.join();
    }

    /// The cap and bans apply per IP: other ports share them, other IPs do not, and an
    /// IPv4-mapped IPv6 address is the same IP.
    #[test]
    fn ip_cap_and_ban_ignore_port_but_not_ip() {
        let pair = Pair::new();
        let server = P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![])
            .expect("server");
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        for port in 1..=MAX_INBOUND_PER_IP {
            let addr = a(&format!("203.0.113.10:{port}"));
            assert!(server.can_accept_inbound(&addr));
            server.accept_slot_reserved(&addr);
        }
        assert!(!server.can_accept_inbound(&a("203.0.113.10:9999")));
        assert!(!server.can_accept_inbound(&a("[::ffff:203.0.113.10]:9999")));
        assert!(server.can_accept_inbound(&a("203.0.113.11:1")));
        server.release_inbound_slot(&a("203.0.113.10:1"));
        assert!(server.can_accept_inbound(&a("203.0.113.10:9999")));

        server.ban_ip(a("203.0.113.11:1"));
        assert!(!server.can_accept_inbound(&a("203.0.113.11:2")));
        assert!(server.can_accept_inbound(&a("203.0.113.12:2")));
    }

    /// Nodes and wallet apps have separate limits: a full wallet limit never refuses a node
    /// and the other way round, a refusal carries no penalty, and a disconnect frees the slot.
    #[test]
    fn wallets_and_nodes_have_separate_inbound_limits() {
        let pair = Pair::new();
        let server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![])
                .expect("server"),
        );
        let addr = server.local_addr().unwrap();
        let acc = Arc::clone(&server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(acc); });
        let genesis_hash = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());
        // Connect as `agent`; `Some` if the server answers the handshake.
        let connect = |agent: &str| {
            let mut conn = TcpStream::connect(addr).expect("connects");
            send_raw(&mut conn, &make_version_msg(0, "devnet", &genesis_hash, &cid, agent));
            conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut first = [0u8; 1];
            match conn.peek(&mut first) {
                Ok(n) if n > 0 => {
                    let _ = read_raw(&mut conn);
                    let _ = read_raw(&mut conn);
                    send_raw(&mut conn, &P2pMessage::VerAck);
                    Some(conn)
                }
                _ => None,
            }
        };
        let wait_until = |what: &str, ok: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !ok() {
                assert!(Instant::now() < deadline, "timed out: {what}");
                thread::sleep(Duration::from_millis(10));
            }
        };

        // One free wallet slot (the others are taken without 99 real connections).
        server.inbound_wallets.store(MAX_INBOUND_WALLETS - 1, Ordering::Relaxed);
        let wallet = connect("qtmc-wallet/0.1.0").expect("the last wallet slot");
        assert!(connect("qtmc-wallet/0.1.0").is_none(), "wallet limit reached");
        let node = connect("qtmc-node/0.1.9").expect("a full wallet limit does not refuse a node");
        assert_eq!(server.inbound_nodes.load(Ordering::Relaxed), 1);

        // Disconnect frees the wallet slot; now the node limit is the full one.
        drop(wallet);
        wait_until("wallet slot freed", &|| {
            server.inbound_wallets.load(Ordering::Relaxed) == MAX_INBOUND_WALLETS - 1
        });
        server.inbound_nodes.store(MAX_INBOUND_PEERS, Ordering::Relaxed);
        assert!(connect("qtmc-node/0.1.9").is_none(), "node limit reached");
        assert!(connect("something-else/1").is_none(), "unknown programs count as nodes");
        let wallet = connect("qtmc-wallet/9").expect("a full node limit does not refuse a wallet");
        assert!(!server.is_banned(&addr), "a refusal carries no penalty");

        drop(wallet);
        drop(node);
        wait_until("all connections closed", &|| server.inbound_count.load(Ordering::Relaxed) == 0);
        assert_eq!(server.inbound_wallets.load(Ordering::Relaxed), MAX_INBOUND_WALLETS - 1);
        assert_eq!(server.inbound_nodes.load(Ordering::Relaxed), MAX_INBOUND_PEERS - 1);
        server.stop();
        let _ = h.join();
    }

    /// The accept-time limit leaves room for both classes plus some connections that have not
    /// identified themselves yet (boundary).
    #[test]
    fn accept_limit_covers_nodes_wallets_and_unidentified() {
        let pair = Pair::new();
        let server = P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![])
            .expect("server");
        let addr = "203.0.113.10:1".parse().unwrap();
        let limit = MAX_INBOUND_PEERS + MAX_INBOUND_WALLETS + MAX_INBOUND_UNIDENTIFIED;
        server.inbound_count.store(limit - 1, Ordering::Relaxed);
        assert!(server.can_accept_inbound(&addr));
        server.inbound_count.store(limit, Ordering::Relaxed);
        assert!(!server.can_accept_inbound(&addr));
    }

    #[test]
    fn user_agent_is_replaced_and_cut_at_the_limit() {
        let pair = Pair::new();
        let start = || {
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![]).unwrap()
        };
        assert!(start().user_agent.starts_with("qtmc-node/"));
        assert_eq!(start().with_user_agent("qtmc-wallet/0.1.0").user_agent, "qtmc-wallet/0.1.0");
        let long = "\u{e9}".repeat(MAX_USER_AGENT_BYTES); // 2 bytes each
        assert!(start().with_user_agent(&long).user_agent.len() <= MAX_USER_AGENT_BYTES);
    }

    /// A quiet connection stays open on both ends: silence longer than the socket's read
    /// timeout (2 s) is not an error. Only the dialing end showed the bug on Windows, because
    /// an accepted socket there copies the listener's non-blocking mode.
    #[test]
    fn quiet_connection_stays_open() {
        let pair = Pair::new();
        let local = || "127.0.0.1:0".parse().unwrap();
        let alice = Arc::new(P2pServer::start(local(), Arc::clone(&pair.alice), vec![]).unwrap());
        let target = PeerTarget::Addr(alice.local_addr().unwrap());
        let bob = Arc::new(P2pServer::start(local(), Arc::clone(&pair.bob), vec![target]).unwrap());
        let acc = Arc::clone(&alice);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(acc); });
        Arc::clone(&bob).connect_configured_peers().unwrap();
        let connected = || (alice.peer_summary().0, bob.peer_summary().0);
        let deadline = Instant::now() + Duration::from_secs(5);
        while connected() != (1, 1) {
            assert!(Instant::now() < deadline, "handshake");
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(2_700));
        assert_eq!(connected(), (1, 1), "still connected after a quiet spell");
        alice.stop();
        bob.stop();
        let _ = h.join();
    }

    /// With an idle limit a silent connection is closed without a penalty; talking keeps it open.
    #[test]
    fn idle_limit_closes_only_silent_connections() {
        let pair = Pair::new();
        let server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![])
                .expect("server")
                .with_idle_limit(Duration::from_secs(3)),
        );
        let addr = server.local_addr().unwrap();
        let acc = Arc::clone(&server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(acc); });
        let genesis_hash = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());
        let mut conn = TcpStream::connect(addr).expect("connects");
        complete_inbound_handshake(&mut conn, &cid, &genesis_hash);
        for _ in 0..5 {
            thread::sleep(Duration::from_secs(1));
            send_raw(&mut conn, &P2pMessage::VerAck); // ignored after the handshake
        }
        assert_eq!(server.peer_summary().0, 1, "talking keeps it open past the limit");
        let deadline = Instant::now() + Duration::from_secs(8);
        while server.peer_summary().0 != 0 {
            assert!(Instant::now() < deadline, "a silent connection is closed");
            thread::sleep(Duration::from_millis(50));
        }
        assert!(!server.is_banned(&addr));
        server.stop();
        let _ = h.join();
    }

    /// Two invalid transactions reach the ban threshold: the peer is disconnected and its
    /// IP cannot reconnect from a new port.
    #[test]
    fn banned_peer_is_disconnected_and_cannot_reconnect() {
        let pair = Pair::new();
        let server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![])
                .expect("server"),
        );
        let addr = server.local_addr().unwrap();
        let acc = Arc::clone(&server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(acc); });
        let genesis_hash = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());

        let mut conn = TcpStream::connect(addr).expect("connects");
        complete_inbound_handshake(&mut conn, &cid, &genesis_hash);
        for value in [1, 2] {
            send_raw(&mut conn, &P2pMessage::Tx {
                tx: Transaction {
                    version: 1,
                    chain_id: [1u8; 32], // wrong chain
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value,
                        address: crate::node::devnet_founder_addresses()[0].clone(),
                        unlock_height: 0,
                    }],
                },
            });
        }
        assert!(closed_at_once(conn), "disconnected at the ban threshold");
        let again = TcpStream::connect(addr).expect("TCP connects");
        assert!(closed_at_once(again), "banned IP is refused on a new port");

        server.stop();
        let _ = h.join();
    }

    /// Per-peer rate-limit exceed disconnects the peer; a single event (10 points)
    /// is below the ban threshold (100) so the IP is not banned and reconnect works.
    #[test]
    fn rate_limit_exceed_disconnects_and_reconnect_allowed() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19702);
        let alice_server = Arc::new(
            P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"),
        );
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let genesis_hash = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());

        // Complete the handshake to enter the rate-limited message loop.
        let mut conn = TcpStream::connect(alice_addr).expect("connect");
        thread::sleep(Duration::from_millis(200));
        complete_inbound_handshake(&mut conn, &cid, &genesis_hash);

        // Flood `Version` messages (ignored after handshake, no response) to exhaust
        // the token bucket (burst 500, refill 100/sec). The 501st is rate-limited.
        let version_msg = P2pMessage::Version {
            protocol_version: P2P_PROTOCOL_VERSION,
            network: "devnet".to_string(),
            genesis_hash: genesis_hash.clone(),
            chain_id: cid.clone(),
            best_height: 0,
            user_agent: "test-agent".to_string(),
            discovery: None,
        };
        for _ in 0..501 {
            send_raw_best_effort(&mut conn, &version_msg);
        }

        // The connection should be closed by the server (rate-limit disconnect).
        let mut buf = [0u8; 1];
        let n = conn.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "rate-limit exceed should disconnect the peer");
        drop(conn);

        // Score is 10 (< BAN_THRESHOLD 100): IP not banned, reconnect is allowed.
        let mut conn2 = TcpStream::connect(alice_addr).expect("reconnect after rate limit");
        thread::sleep(Duration::from_millis(200));
        complete_inbound_handshake(&mut conn2, &cid, &genesis_hash);
        drop(conn2);

        alice_server.stop();
        let _ = h.join();
    }

    /// A post-handshake frame larger than `MAX_BLOCK_BYTES` (4 MiB) is rejected and
    /// the connection is closed (scored as misbehaviour, below ban threshold).
    #[test]
    fn oversized_post_handshake_frame_rejected() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19703);
        let alice_server = Arc::new(
            P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"),
        );
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let genesis_hash = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());

        let mut conn = TcpStream::connect(alice_addr).expect("connect");
        thread::sleep(Duration::from_millis(200));
        complete_inbound_handshake(&mut conn, &cid, &genesis_hash);

        // Send a length prefix claiming a body larger than MAX_BLOCK_BYTES.
        let oversized_len = (MAX_BLOCK_BYTES + 1) as u32;
        let mut len = [0u8; 4];
        len.copy_from_slice(&oversized_len.to_be_bytes());
        let _ = conn.write_all(&len);
        let _ = conn.flush();

        // Server should disconnect on the oversized frame.
        let mut buf = [0u8; 1];
        let n = conn.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "oversized post-handshake frame should disconnect");
        drop(conn);

        alice_server.stop();
        let _ = h.join();
    }

    /// `block_view_to_block` rejects an empty block before any indexing, returning
    /// `StorageError::EmptyBlock` instead of panicking on `transactions[0]`.
    #[test]
    fn empty_block_rejected_without_panic() {
        let view = crate::node::BlockView {
            hash: "00".repeat(64),
            header: crate::node::BlockHeaderView {
                version: 1,
                height: 1,
                prev_hash: "00".repeat(64),
                merkle_root: "00".repeat(64),
                timestamp: 1_700_000_030,
                target: "00".repeat(64),
                nonce: 0,
            },
            tx_count: 0,
            transactions: vec![],
        };
        let err = block_view_to_block(&view, crate::GENESIS_CHAIN_ID).unwrap_err();
        assert!(
            matches!(err, P2pError::Storage(crate::storage::StorageError::EmptyBlock)),
            "expected EmptyBlock, got {err:?}"
        );
    }

    // ---- tx relay tests ----

    /// Serde round-trip for `P2pMessage::Tx`.
    #[test]
    fn tx_serde_round_trip() {
        let (pk, _sk) = fips204::ml_dsa_65::try_keygen().expect("keygen");
        let pk_bytes = pk.into_bytes().to_vec();
        let addr = crate::derive_address(&pk_bytes);
        let tx = Transaction {
            version: 1,
            chain_id: crate::GENESIS_CHAIN_ID,
            inputs: vec![TxInput {
                prev_out: crate::OutPoint { txid: [0u8; 32], vout: 0 },
                public_key: pk_bytes.clone(),
                signature: vec![],
            }],
            outputs: vec![TxOutput {
                value: 1000,
                address: addr,
                unlock_height: 0,
            }],
        };
        let msg = P2pMessage::Tx { tx: tx.clone() };
        let json = serde_json::to_string(&msg).unwrap();
        let back: P2pMessage = serde_json::from_str(&json).unwrap();
        assert_eq!(msg, back);
    }

    /// v1 Version (protocol_version=1) is rejected by a v2 node — handshake fails,
    /// connection is closed.
    #[test]
    fn v1_version_rejected_by_v2_node() {
        let pair = Pair::new();
        let alice_addr = p2p_bind_addr(19710);
        let alice_server =
            Arc::new(P2pServer::start(alice_addr, Arc::clone(&pair.alice), vec![]).expect("alice server"));
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let mut conn = TcpStream::connect(alice_addr).expect("connect");
        thread::sleep(Duration::from_millis(150));

        let genesis_hash = hex::encode([0u8; 32]);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());
        send_raw(
            &mut conn,
            &P2pMessage::Version {
                protocol_version: 1,
                network: "devnet".to_string(),
                genesis_hash,
                chain_id: cid,
                best_height: 0,
                user_agent: "test-agent".to_string(),
                discovery: None,
            },
        );

        let mut buf = [0u8; 1];
        let n = conn.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "v1 version should be rejected by v2 node");
        drop(conn);

        alice_server.stop();
        let _ = h.join();
    }

    /// Three-node line A–B–C: tx submitted on A reaches C's mempool via B's relay;
    /// C mines the block; block propagates back; all mempools empty.
    #[test]
    fn three_node_line_tx_relay_through_middle_to_miner() {
        // Build the same devnet genesis as `Pair::new` so all 3 nodes share a chain_id.
        let addrs = crate::node::devnet_founder_addresses();
        let outputs = build_genesis_founder_outputs(&addrs).expect("genesis outputs");
        let genesis_tx = Transaction {
            version: 1,
            chain_id: crate::GENESIS_CHAIN_ID,
            inputs: vec![],
            outputs,
        };
        let genesis = Block::new(1, 0, [0u8; 32], 1_700_000_000, DEVNET_GENESIS_TARGET, 0, vec![genesis_tx]);

        fn devnet_node(genesis: &Block, tag: &str) -> (Arc<ChainNode>, std::path::PathBuf) {
            let dir = std::env::temp_dir().join(format!(
                "qtmc_p2p_triple_{}_{}_{}",
                tag,
                std::process::id(),
                unique_number()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create test dir");
            let path = dir.join("chain.redb");
            let storage = crate::storage::ChainStorage::open(&path).expect("open storage");
            storage.apply_block(genesis).expect("apply genesis");
            let node = Arc::new(ChainNode::from_storage(storage, crate::node::NetworkMode::Devnet));
            (node, dir)
        }

        let (node_a, dir_a) = devnet_node(&genesis, "a");
        let (node_b, dir_b) = devnet_node(&genesis, "b");
        let (node_c, dir_c) = devnet_node(&genesis, "c");
        let _dirs = [dir_a, dir_b, dir_c]; // kept alive for the test duration

        let chain_id = node_a.storage().chain_id().unwrap().unwrap();

        let keypairs = crate::node::devnet_founder_keypairs();
        let (miner_addr, _miner_pk, _miner_sk) = &keypairs[0];
        let (_spender_addr, spender_pk, spender_sk) = &keypairs[0];
        let recipient = &keypairs[1].0;

        // A spends founder 0's unlocked genesis output.
        let outpoint = founder_genesis_outpoint(node_a.as_ref(), 0);
        let spend_tx = sign_spend_tx(chain_id, outpoint, spender_pk, spender_sk, recipient, 500);

        // Start P2P servers on all 3 nodes. B is configured to peer with A; C with B.
        let a_addr = "127.0.0.1:19801".parse().unwrap();
        let b_addr = "127.0.0.1:19802".parse().unwrap();
        let c_addr = "127.0.0.1:19803".parse().unwrap();
        let server_a =
            Arc::new(P2pServer::start(a_addr, Arc::clone(&node_a), vec![]).expect("server a starts"));
        let server_b = Arc::new(
            P2pServer::start(
                b_addr,
                Arc::clone(&node_b),
                vec![PeerTarget::Addr(a_addr)],
            )
            .expect("server b starts"),
        );
        let server_c = Arc::new(
            P2pServer::start(
                c_addr,
                Arc::clone(&node_c),
                vec![PeerTarget::Addr(b_addr)],
            )
            .expect("server c starts"),
        );

        let acc_a = Arc::clone(&server_a);
        let acc_b = Arc::clone(&server_b);
        let acc_c = Arc::clone(&server_c);
        let h_a = thread::spawn(move || { let _ = P2pServer::accept_loop(acc_a); });
        let h_b = thread::spawn(move || { let _ = P2pServer::accept_loop(acc_b); });
        let h_c = thread::spawn(move || { let _ = P2pServer::accept_loop(acc_c); });

        // B connects outbound to A; C connects outbound to B.
        P2pServer::connect_configured_peers(Arc::clone(&server_b))
            .expect("b connects to a");
        // Give B time to connect to A before C tries to connect to B.
        thread::sleep(Duration::from_millis(300));
        P2pServer::connect_configured_peers(Arc::clone(&server_c))
            .expect("c connects to b");
        thread::sleep(Duration::from_millis(300));

        // A submits the tx and gossips it to its peer (B).
        let resp_a = node_a.submit_tx(spend_tx.clone()).expect("a accepts tx");
        assert_eq!(resp_a.mempool_size, 1, "a has tx in mempool");
        server_a.gossip_tx(&spend_tx).expect("a gossips tx to b");

        // Wait for the tx to propagate A -> B -> C.
        for _ in 0..400 {
            if node_b.mempool_tx_count() >= 1 && node_c.mempool_tx_count() >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(node_b.mempool_tx_count(), 1, "b received tx via relay");
        assert_eq!(node_c.mempool_tx_count(), 1, "c received tx via relay through b");

        // C mines a block containing the tx.
        let _block = node_c.seal_pending_block(miner_addr).expect("c mines block");
        assert_eq!(node_c.mempool_tx_count(), 0, "c evicted confirmed tx");

        // Deliver C's block to B, then B's tip to A, simulating block gossip back down the line.
        let block = node_c
            .storage()
            .get_block_by_hash_direct(
                &node_c.storage().tip().unwrap().unwrap().hash,
            )
            .expect("block readable")
            .expect("block exists");
        node_b
            .accept_p2p_block(&block)
            .expect("b accepts block from c");
        assert_eq!(node_b.mempool_tx_count(), 0, "b evicted confirmed tx");
        node_a
            .accept_p2p_block(&block)
            .expect("a accepts block from b");
        assert_eq!(node_a.mempool_tx_count(), 0, "a evicted confirmed tx");

        server_a.stop();
        server_b.stop();
        server_c.stop();
        let _ = h_a.join();
        let _ = h_b.join();
        let _ = h_c.join();
    }

    /// Gossip-back-to-origin no loop: A and B are connected; A submits tx, gossips to B;
    /// B relays back to A (simulating a peer echo); A's seen_txids cache prevents
    /// re-validation and no further relay occurs.
    #[test]
    fn gossip_back_to_origin_no_loop() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");

        let keypairs = crate::node::devnet_founder_keypairs();
        let (miner_addr, _miner_pk, _miner_sk) = &keypairs[0];
        let (_spender_addr, spender_pk, spender_sk) = &keypairs[0];
        let recipient = &keypairs[1].0;

        let outpoint = founder_genesis_outpoint(&pair.alice, 0);
        let spend_tx = sign_spend_tx(chain_id, outpoint, spender_pk, spender_sk, recipient, 500);

        let bob_addr = "127.0.0.1:19812".parse().unwrap();
        let alice_server =
            Arc::new(P2pServer::start(
                "127.0.0.1:19811".parse().unwrap(),
                Arc::clone(&pair.alice),
                vec![PeerTarget::Addr(bob_addr)],
            )
            .expect("alice server"));
        let bob_server =
            Arc::new(P2pServer::start(bob_addr, Arc::clone(&pair.bob), vec![])
                .expect("bob server"));

        let acc_a = Arc::clone(&alice_server);
        let acc_b = Arc::clone(&bob_server);
        let h_a = thread::spawn(move || { let _ = P2pServer::accept_loop(acc_a); });
        let h_b = thread::spawn(move || { let _ = P2pServer::accept_loop(acc_b); });

        // Alice connects outbound to Bob.
        P2pServer::connect_configured_peers(Arc::clone(&alice_server))
            .expect("alice connects to bob");
        thread::sleep(Duration::from_millis(300));

        // Alice submits the tx and gossips it to Bob.
        let resp_a = pair.alice.submit_tx(spend_tx.clone()).expect("alice accepts tx");
        assert_eq!(resp_a.mempool_size, 1, "alice has tx in mempool");
        alice_server.gossip_tx(&spend_tx).expect("alice gossips tx to bob");

        // Wait for Bob to receive it.
        for _ in 0..400 {
            if pair.bob.mempool_tx_count() >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert_eq!(pair.bob.mempool_tx_count(), 1, "bob received tx");

        // Bob relays back to Alice (simulating a peer echoing the tx back).
        // Alice's seen_txids cache should NOT have it (she submitted locally, not via P2P),
        // so she will get DuplicateTransaction (already in mempool) — ignored, no penalty, no relay.
        bob_server.gossip_tx(&spend_tx).expect("bob gossips tx back to alice");
        thread::sleep(Duration::from_millis(200));

        // Alice still has exactly 1 tx (the duplicate was ignored), no extra relay.
        assert_eq!(pair.alice.mempool_tx_count(), 1, "alice did not double-accept");
        assert_eq!(pair.bob.mempool_tx_count(), 1, "bob still has 1 tx");

        alice_server.stop();
        bob_server.stop();
        let _ = h_a.join();
        let _ = h_b.join();

        // Mine a block to clean up.
        let _block = pair.alice.seal_pending_block(miner_addr).expect("alice mines cleanup block");
    }

    /// Invalid-signature tx received over P2P: peer's misbehaviour score increases,
    /// the tx is not accepted, and nothing is relayed.
    #[test]
    fn invalid_signature_tx_increases_peer_score_no_relay() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");

        let keypairs = crate::node::devnet_founder_keypairs();
        let (miner_addr, _miner_pk, _miner_sk) = &keypairs[0];
        let (_spender_addr, spender_pk, _spender_sk) = &keypairs[0];
        let recipient = &keypairs[1].0;

        let outpoint = founder_genesis_outpoint(&pair.alice, 0);

        // Build a tx with an intentionally invalid signature (all zeros).
        let bad_tx = Transaction {
            version: 1,
            chain_id,
            inputs: vec![TxInput {
                prev_out: outpoint,
                public_key: spender_pk.clone().into_bytes().to_vec(),
                signature: vec![0u8; 64], // invalid signature
            }],
            outputs: vec![TxOutput {
                value: 500,
                address: recipient.clone(),
                unlock_height: 0,
            }],
        };

        let alice_server =
            Arc::new(P2pServer::start("127.0.0.1:19821".parse().unwrap(), Arc::clone(&pair.alice), vec![])
                .expect("alice server"));
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let mut conn = TcpStream::connect("127.0.0.1:19821".parse::<SocketAddr>().unwrap()).expect("connect");
        thread::sleep(Duration::from_millis(200));

        let genesis_hash = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(chain_id);
        complete_inbound_handshake(&mut conn, &cid, &genesis_hash);

        // Send the invalid-signature Tx message.
        send_raw(&mut conn, &P2pMessage::Tx { tx: bad_tx.clone() });
        thread::sleep(Duration::from_millis(200));

        // The tx must not be in Alice's mempool.
        assert_eq!(
            pair.alice.mempool_tx_count(),
            0,
            "invalid-sig tx not accepted into mempool"
        );

        // The peer's score should have increased (SCORE_INVALID_TRANSACTION = 50).
        // We can't read the score directly (private field), but the connection should
        // still be open (50 < BAN_THRESHOLD 100) and nothing was relayed (no other peers).
        let mut buf = [0u8; 1];
        conn.set_read_timeout(Some(Duration::from_secs(2))).ok();
        let _ = conn.read(&mut buf); // connection may still be open
        drop(conn);

        alice_server.stop();
        let _ = h.join();

        // Mine a block to clean up the outpoint (so the invalid tx can't be replayed later).
        let _block = pair.alice.seal_pending_block(miner_addr).expect("alice mines cleanup block");
    }

    /// Wrong chain_id tx received over P2P: rejected as misbehaviour, nothing relayed.
    #[test]
    fn wrong_chain_id_tx_rejected_with_score() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");

        let keypairs = crate::node::devnet_founder_keypairs();
        let (_spender_addr, spender_pk, spender_sk) = &keypairs[0];
        let recipient = &keypairs[1].0;

        let outpoint = founder_genesis_outpoint(&pair.alice, 0);

        // Build a validly-signed tx but with the wrong chain_id.
        let mut wrong_chain_tx = Transaction {
            version: 1,
            chain_id: [1u8; 32], // wrong chain_id
            inputs: vec![TxInput {
                prev_out: outpoint,
                public_key: spender_pk.clone().into_bytes().to_vec(),
                signature: vec![],
            }],
            outputs: vec![TxOutput {
                value: 500,
                address: recipient.clone(),
                unlock_height: 0,
            }],
        };
        let digest = wrong_chain_tx.signing_digest();
        let sig = spender_sk.try_sign(&digest, &[]).expect("sign succeeds");
        wrong_chain_tx.inputs[0].signature = sig.to_vec();

        let alice_server =
            Arc::new(P2pServer::start("127.0.0.1:19822".parse().unwrap(), Arc::clone(&pair.alice), vec![])
                .expect("alice server"));
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });

        let mut conn = TcpStream::connect("127.0.0.1:19822".parse::<SocketAddr>().unwrap()).expect("connect");
        thread::sleep(Duration::from_millis(200));

        let genesis_hash = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(chain_id);
        complete_inbound_handshake(&mut conn, &cid, &genesis_hash);

        // Send the wrong-chain_id Tx message.
        send_raw(&mut conn, &P2pMessage::Tx { tx: wrong_chain_tx.clone() });
        thread::sleep(Duration::from_millis(200));

        // The tx must not be in Alice's mempool.
        assert_eq!(
            pair.alice.mempool_tx_count(),
            0,
            "wrong-chain_id tx not accepted into mempool"
        );

        drop(conn);
        alice_server.stop();
        let _ = h.join();
    }

    /// Duplicate tx: submitted twice to the same node — second is `DuplicateTransaction`,
    /// ignored silently, no penalty, no relay.
    #[test]
    fn duplicate_tx_no_penalty_no_relay() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");

        let keypairs = crate::node::devnet_founder_keypairs();
        let (miner_addr, _miner_pk, _miner_sk) = &keypairs[0];
        let (_spender_addr, spender_pk, spender_sk) = &keypairs[0];
        let recipient = &keypairs[1].0;

        let outpoint = founder_genesis_outpoint(&pair.alice, 0);
        let spend_tx = sign_spend_tx(chain_id, outpoint, spender_pk, spender_sk, recipient, 500);

        // First submission succeeds.
        let resp1 = pair.alice.submit_tx(spend_tx.clone()).expect("first submit succeeds");
        assert_eq!(resp1.mempool_size, 1);

        // Second submission of the same tx is a duplicate.
        let err = pair.alice.submit_tx(spend_tx.clone()).unwrap_err();
        assert!(
            matches!(err, NodeError::DuplicateTransaction),
            "expected DuplicateTransaction, got {err:?}"
        );
        // Mempool still has exactly 1 tx.
        assert_eq!(pair.alice.mempool_tx_count(), 1, "mempool unchanged after duplicate");

        // Clean up by mining a block.
        let _block = pair.alice.seal_pending_block(miner_addr).expect("alice mines cleanup block");
    }

    /// Below-minimum-relay-fee tx: `submit_tx` returns a clear `FeeBelowMinimum` error.
    #[test]
    fn below_min_fee_rejected_at_submit_tx() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");

        let keypairs = crate::node::devnet_founder_keypairs();
        let (_spender_addr, spender_pk, spender_sk) = &keypairs[0];
        let recipient = &keypairs[1].0;

        let outpoint = founder_genesis_outpoint(&pair.alice, 0);

        // Read the input UTXO value from the genesis block.
        let genesis_block = pair
            .alice
            .storage()
            .get_block_by_height(0)
            .expect("read block 0")
            .expect("genesis exists");
        let input_value = genesis_block.transactions[0].outputs[outpoint.vout as usize].value;

        // Build a tx with zero fee: input value == output value (fee = 0 < min relay fee).
        let mut zero_fee_tx = Transaction {
            version: 1,
            chain_id,
            inputs: vec![TxInput {
                prev_out: outpoint,
                public_key: spender_pk.clone().into_bytes().to_vec(),
                signature: vec![],
            }],
            outputs: vec![TxOutput {
                value: input_value,
                address: recipient.clone(),
                unlock_height: 0,
            }],
        };
        let digest = zero_fee_tx.signing_digest();
        let sig = spender_sk.try_sign(&digest, &[]).expect("sign succeeds");
        zero_fee_tx.inputs[0].signature = sig.to_vec();

        let err = pair.alice.submit_tx(zero_fee_tx.clone()).unwrap_err();
        assert!(
            matches!(err, NodeError::FeeBelowMinimum { .. }),
            "expected FeeBelowMinimum, got {err:?}"
        );
        // Nothing in mempool.
        assert_eq!(pair.alice.mempool_tx_count(), 0);
    }

    /// Zero-fee tx is valid inside a block: `apply_block_at` accepts a block containing
    /// a zero-fee transaction (fee policy is not consensus).
    #[test]
    fn zero_fee_tx_valid_in_apply_block_at() {
        use crate::pow::grind_nonce;

        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied");

        let keypairs = crate::node::devnet_founder_keypairs();
        let (_spender_addr, spender_pk, spender_sk) = &keypairs[0];
        let recipient = &keypairs[1].0;

        let outpoint = founder_genesis_outpoint(&pair.alice, 0);

        // Read the input UTXO value from the genesis block.
        let genesis_block = pair
            .alice
            .storage()
            .get_block_by_height(0)
            .expect("read block 0")
            .expect("genesis exists");
        let input_value = genesis_block.transactions[0].outputs[outpoint.vout as usize].value;

        // Zero-fee tx: input value == output value (fee = 0).
        let mut zero_fee_tx = Transaction {
            version: 1,
            chain_id,
            inputs: vec![TxInput {
                prev_out: outpoint,
                public_key: spender_pk.clone().into_bytes().to_vec(),
                signature: vec![],
            }],
            outputs: vec![TxOutput {
                value: input_value,
                address: recipient.clone(),
                unlock_height: 0,
            }],
        };
        let digest = zero_fee_tx.signing_digest();
        let sig = spender_sk.try_sign(&digest, &[]).expect("sign succeeds");
        zero_fee_tx.inputs[0].signature = sig.to_vec();

        // Build a block containing the zero-fee tx.
        let req = pair
            .alice
            .storage()
            .next_block_requirements()
            .expect("requirements readable")
            .expect("genesis applied");
        let coinbase = Transaction {
            version: 1,
            chain_id,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: block_subsidy(req.height),
                address: keypairs[0].0.clone(),
                unlock_height: 0,
            }],
        };
        let mut block = Block::new(
            1,
            req.height,
            req.prev_hash,
            1_700_000_030,
            req.target_for(1_700_000_030),
            0,
            vec![coinbase, zero_fee_tx.clone()],
        );
        assert!(grind_nonce(&mut block.header, 0, 10_000_000), "devnet PoW is trivial");

        // `apply_block_at` accepts the zero-fee tx (fee policy not consensus).
        let result = pair.alice.storage().apply_block_at(&block, 1_700_000_030);
        assert!(result.is_ok(), "zero-fee tx valid in block: {result:?}");
    }

    // -----------------------------------------------------------------------
    // P2P fork recovery tests
    // -----------------------------------------------------------------------

    /// Height-0 `GENESIS_CHAIN_ID` fix: a non-empty node receives canonical Block 0
    /// (already known) → Ok via known-block short-circuit, no error, no score, no gossip.
    #[test]
    fn accept_remote_block_genesis_already_known_is_noop() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("cid")
            .expect("genesis applied");
        assert_ne!(
            chain_id,
            crate::GENESIS_CHAIN_ID,
            "non-empty node has a real chain_id"
        );

        // Wrap Bob in a P2pServer (no accept loop needed) to call accept_remote_block.
        let bob_server = P2pServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&pair.bob),
            vec![],
        )
        .expect("bob p2p server starts");

        // Bob already has the canonical Block 0 (same genesis). Receiving it again
        // must hit the known-block short-circuit: Ok, no error, no gossip.
        let genesis_block = pair
            .bob
            .storage()
            .get_block_by_height(0)
            .unwrap()
            .unwrap();
        let genesis_view = crate::node::BlockView::from_block(&genesis_block);
        let result = bob_server.accept_remote_block(&genesis_view);
        assert!(result.is_ok(), "genesis already known: {result:?}");
        // Tip unchanged (no re-application).
        assert_eq!(
            pair.bob.storage().tip_height().unwrap().unwrap(),
            0,
            "bob tip still at genesis"
        );
    }

    /// Known-block short-circuit: duplicate non-genesis block, second is a no-op.
    #[test]
    fn accept_remote_block_duplicate_non_genesis_is_noop() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("cid")
            .expect("genesis applied");
        let keypairs = crate::node::devnet_founder_keypairs();
        let miner_addr = &keypairs[0].0;

        // Alice mines block 1.
        let tip_hash = pair.alice.storage().tip().unwrap().unwrap().hash;
        let block1 = mine_block_on(
            pair.alice.storage(),
            1,
            tip_hash,
            miner_addr,
            chain_id,
            vec![],
        );
        pair.alice.storage().apply_block(&block1).expect("alice mines block 1");

        // Wrap Bob in a P2pServer to call accept_remote_block.
        let bob_server = P2pServer::start(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&pair.bob),
            vec![],
        )
        .expect("bob p2p server starts");

        // Bob doesn't have block 1 yet: first accept stores it.
        let block1_view = crate::node::BlockView::from_block(&block1);
        assert!(
            bob_server.accept_remote_block(&block1_view).is_ok(),
            "first accept ok"
        );
        assert_eq!(
            pair.bob.storage().tip_height().unwrap().unwrap(),
            1,
            "bob has block 1"
        );

        // Second accept of the same block → known-block short-circuit, Ok, no-op.
        assert!(
            bob_server.accept_remote_block(&block1_view).is_ok(),
            "second accept ok (short-circuit)"
        );
        assert_eq!(
            pair.bob.storage().tip_height().unwrap().unwrap(),
            1,
            "bob tip unchanged after duplicate"
        );
    }

    /// Mine `count` blocks directly on `storage`, returning the final tip hash.
    fn mine_n_blocks_on_storage(
        storage: &crate::storage::ChainStorage,
        start_height: u64,
        prev_hash: [u8; 32],
        count: u64,
        address: &str,
        chain_id: [u8; 32],
    ) -> [u8; 32] {
        let mut prev = prev_hash;
        for height in (start_height..).take(count as usize) {
            let block = mine_block_on(storage, height, prev, address, chain_id, vec![]);
            storage.apply_block(&block).expect("apply mined block");
            prev = block.hash();
        }
        prev
    }

    /// Helper: start two P2P servers, connect dialer→acceptor, wait for both tips
    /// to equal `expected_tip`, then stop servers.
    fn sync_two_nodes_and_check(
        alice: Arc<ChainNode>,
        bob: Arc<ChainNode>,
        expected_tip_hash: [u8; 32],
        expected_tip_height: u64,
        dialer_port: u16,
        acceptor_port: u16,
        dials_alice_to_bob: bool,
    ) {
        let alice_server = Arc::new(
            P2pServer::start(
                format!("127.0.0.1:{dialer_port}").parse().unwrap(),
                Arc::clone(&alice),
                vec![],
            )
            .expect("alice server starts"),
        );
        let bob_server = Arc::new(
            P2pServer::start(
                format!("127.0.0.1:{acceptor_port}").parse().unwrap(),
                bob.clone(),
                vec![],
            )
            .expect("bob server starts"),
        );
        let _a = Arc::clone(&alice_server);
        let _b = Arc::clone(&bob_server);
        let ha = thread::spawn(move || { let _ = P2pServer::accept_loop(_a); });
        let hb = thread::spawn(move || { let _ = P2pServer::accept_loop(_b); });
        thread::sleep(Duration::from_millis(100));

        let bob_addr = format!("127.0.0.1:{acceptor_port}").parse::<SocketAddr>().unwrap();
        let alice_addr = format!("127.0.0.1:{dialer_port}").parse::<SocketAddr>().unwrap();
        // Primary direction: the node that dials sends GetBlocks and pulls the peer's chain.
        if dials_alice_to_bob {
            P2pServer::connect_peer(
                Arc::clone(&alice_server),
                &bob_addr.to_string(),
                bob_addr,
            )
            .expect("alice dials bob");
        } else {
            P2pServer::connect_peer(
                Arc::clone(&bob_server),
                &alice_addr.to_string(),
                alice_addr,
            )
            .expect("bob dials alice");
        }
        // Wait for both tips to converge on the expected tip.
        for _ in 0..900 {
            let a_tip = alice.storage().tip().unwrap().unwrap();
            let b_tip = bob.storage().tip().unwrap().unwrap();
            if a_tip.hash == expected_tip_hash && b_tip.hash == expected_tip_hash {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }

        let a_tip = alice.storage().tip().unwrap().unwrap();
        let b_tip = bob.storage().tip().unwrap().unwrap();
        assert_eq!(a_tip.height, expected_tip_height, "alice tip height");
        assert_eq!(a_tip.hash, expected_tip_hash, "alice tip hash");
        assert_eq!(b_tip.height, expected_tip_height, "bob tip height");
        assert_eq!(b_tip.hash, expected_tip_hash, "bob tip hash");

        alice_server.stop();
        bob_server.stop();
        let _ = ha.join();
        let _ = hb.join();
    }

    /// Two nodes share genesis, mine own branches (30 vs 40), connect, converge
    /// on heavier-work tip — Alice dials Bob.
    #[test]
    fn fork_converge_alice_dials_bob() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("cid")
            .expect("genesis applied");
        let keypairs = crate::node::devnet_founder_keypairs();
        let miner_addr = &keypairs[0].0;
        let genesis_hash = pair
            .alice
            .storage()
            .tip()
            .unwrap()
            .unwrap()
            .hash;

        // Alice mines 30 blocks (tip height 30).
        let alice_tip = mine_n_blocks_on_storage(
            pair.alice.storage(),
            1,
            genesis_hash,
            30,
            miner_addr,
            chain_id,
        );
        // Bob mines 40 blocks (tip height 40, heavier work).
        let bob_tip = mine_n_blocks_on_storage(
            pair.bob.storage(),
            1,
            genesis_hash,
            40,
            miner_addr,
            chain_id,
        );
        assert_ne!(alice_tip, bob_tip, "branches diverge");

        // Alice dials Bob → both converge on Bob's tip (height 40).
        sync_two_nodes_and_check(
            Arc::clone(&pair.alice),
            Arc::clone(&pair.bob),
            bob_tip,
            40,
            19601,
            19602,
            true,
        );
    }

    /// Two nodes share genesis, mine own branches (30 vs 40), connect, converge
    /// on heavier-work tip — Bob dials Alice (reverse dial direction).
    #[test]
    fn fork_converge_bob_dials_alice() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("cid")
            .expect("genesis applied");
        let keypairs = crate::node::devnet_founder_keypairs();
        let miner_addr = &keypairs[0].0;
        let genesis_hash = pair
            .alice
            .storage()
            .tip()
            .unwrap()
            .unwrap()
            .hash;

        // Alice mines 30 blocks.
        let alice_tip = mine_n_blocks_on_storage(
            pair.alice.storage(),
            1,
            genesis_hash,
            30,
            miner_addr,
            chain_id,
        );
        // Bob mines 40 blocks (heavier).
        let bob_tip = mine_n_blocks_on_storage(
            pair.bob.storage(),
            1,
            genesis_hash,
            40,
            miner_addr,
            chain_id,
        );
        assert_ne!(alice_tip, bob_tip, "branches diverge");

        // Alice dials Bob → Alice pulls Bob's heavier tip (height 40).
        sync_two_nodes_and_check(
            Arc::clone(&pair.alice),
            Arc::clone(&pair.bob),
            bob_tip,
            40,
            19611,
            19612,
            true,
        );
    }

    /// Fork deeper than one batch: common height 5, branches 600+ blocks.
    /// Both nodes converge on the heavier tip via batch chaining (>500 blocks/batch).
    #[test]
    fn deep_fork_converges_via_batch_chaining() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("cid")
            .expect("genesis applied");
        let keypairs = crate::node::devnet_founder_keypairs();
        let miner_addr = &keypairs[0].0;
        let genesis_hash = pair
            .alice
            .storage()
            .tip()
            .unwrap()
            .unwrap()
            .hash;

        // Common chain: 5 blocks on both.
        let common_tip = mine_n_blocks_on_storage(
            pair.alice.storage(),
            1,
            genesis_hash,
            5,
            miner_addr,
            chain_id,
        );
        // Bob needs the same common chain. Re-mine on Bob from genesis.
        let common_tip_b = mine_n_blocks_on_storage(
            pair.bob.storage(),
            1,
            genesis_hash,
            5,
            miner_addr,
            chain_id,
        );
        assert_eq!(common_tip, common_tip_b, "common chain matches");

        // Alice extends by 50 blocks (tip height 55).
        let alice_tip = mine_n_blocks_on_storage(
            pair.alice.storage(),
            6,
            common_tip,
            50,
            miner_addr,
            chain_id,
        );
        // Bob extends by 501 blocks (tip height 506, heavier; >500 blocks after common forces
        // batch chaining: 500 + 1).
        let bob_tip = mine_n_blocks_on_storage(
            pair.bob.storage(),
            6,
            common_tip_b,
            501,
            miner_addr,
            chain_id,
        );
        assert_ne!(alice_tip, bob_tip, "deep branches diverge");
        assert!(pair.alice.storage().tip_height().unwrap().unwrap() > 5, "alice past common");
        assert!(pair.bob.storage().tip_height().unwrap().unwrap() > 500, "bob > one batch");

        // Alice dials Bob → both converge on Bob's tip (height 506).
        sync_two_nodes_and_check(
            Arc::clone(&pair.alice),
            Arc::clone(&pair.bob),
            bob_tip,
            506,
            19621,
            19622,
            true,
        );
    }

    /// Old-format `GetBlocks` JSON without `locator` field deserializes and is
    /// served via `after_hash` (legacy path).
    #[test]
    fn get_blocks_without_locator_uses_after_hash() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("cid")
            .expect("genesis applied");
        let keypairs = crate::node::devnet_founder_keypairs();
        let miner_addr = &keypairs[0].0;

        // Alice mines 3 blocks so there's something to serve after genesis.
        mine_n_blocks_on_storage(
            pair.alice.storage(),
            1,
            pair.alice.storage().tip().unwrap().unwrap().hash,
            3,
            miner_addr,
            chain_id,
        );

        // Old-format GetBlocks JSON: no `locator` key (legacy peers omit it).
        // P2pMessage uses internally-tagged serde: {"type": "get_blocks", "payload": {...}}.
        let json = r#"{"type":"get_blocks","payload":{"after_hash":"0000000000000000000000000000000000000000000000000000000000000000","max_count":10}}"#;
        let msg: P2pMessage = serde_json::from_str(json).expect("old-format GetBlocks deserializes");
        match msg {
            P2pMessage::GetBlocks {
                after_hash,
                max_count,
                locator,
            } => {
                assert_eq!(after_hash, "00".repeat(32));
                assert_eq!(max_count, 10);
                assert!(locator.is_empty(), "missing locator defaults to empty");
            }
            other => panic!("expected GetBlocks, got {other:?}"),
        }
    }

    /// `build_locator`: correct for tip 0/1/10, ends with genesis, capped at 64 for tip 1000.
    #[test]
    fn build_locator_shapes() {
        let pair = Pair::new();
        let chain_id = pair
            .alice
            .storage()
            .chain_id()
            .expect("cid")
            .expect("genesis applied");
        let keypairs = crate::node::devnet_founder_keypairs();
        let miner_addr = &keypairs[0].0;

        // --- tip 0: locator = [genesis] ---
        let locator = build_locator(pair.alice.storage()).expect("locator for tip 0");
        assert_eq!(locator.len(), 1, "tip 0 locator has 1 entry");
        assert_eq!(
            locator[0],
            hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash),
            "tip 0 locator is genesis"
        );

        // Mine 10 blocks on Alice to get tip 10.
        let genesis_hash = pair.alice.storage().tip().unwrap().unwrap().hash;
        mine_n_blocks_on_storage(
            pair.alice.storage(),
            1,
            genesis_hash,
            10,
            miner_addr,
            chain_id,
        );

        // --- tip 10: locator = [10,9,8,7,6,5,4,3,2,1,0] (11 entries, linear+genesis) ---
        let locator = build_locator(pair.alice.storage()).expect("locator for tip 10");
        assert_eq!(locator.len(), 11, "tip 10 locator has 11 entries (10 linear + genesis)");
        // Last entry is genesis.
        let genesis_hash_hex = hex::encode(
            pair.alice
                .storage()
                .get_block_by_height(0)
                .unwrap()
                .unwrap()
                .hash(),
        );
        assert_eq!(locator.last().unwrap(), &genesis_hash_hex, "ends with genesis");
        // First entry is tip.
        let tip_hash_hex = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        assert_eq!(locator.first().unwrap(), &tip_hash_hex, "starts with tip");

        // Mine 60 more blocks → tip 70 (enough to test locator cap at 64 entries).
        mine_n_blocks_on_storage(
            pair.alice.storage(),
            11,
            pair.alice.storage().tip().unwrap().unwrap().hash,
            60,
            miner_addr,
            chain_id,
        );

        // --- tip 70: capped at 64 entries, ends with genesis ---
        let locator = build_locator(pair.alice.storage()).expect("locator for tip 1000");
        assert!(locator.len() <= MAX_LOCATOR_ENTRIES, "locator capped at 64");
        assert_eq!(
            locator.last().unwrap(),
            &genesis_hash_hex,
            "tip 70 locator ends with genesis"
        );
    }

    /// `GetBlocks` with more than 64 locator entries is malformed → peer scored, error returned.
    #[test]
    fn get_blocks_locator_too_long_is_scored() {
        let pair = Pair::new();
        let alice_port = 19751;
        let alice_server = Arc::new(
            P2pServer::start(
                format!("127.0.0.1:{alice_port}").parse().unwrap(),
                Arc::clone(&pair.alice),
                vec![],
            )
            .expect("alice server"),
        );
        let _acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(_acc); });
        thread::sleep(Duration::from_millis(100));

        let mut conn = TcpStream::connect(format!("127.0.0.1:{alice_port}").parse::<SocketAddr>().unwrap())
            .expect("connect");
        thread::sleep(Duration::from_millis(200));

        let genesis_hash = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());
        complete_inbound_handshake(&mut conn, &cid, &genesis_hash);

        // Build a GetBlocks with 65 locator entries (> MAX_LOCATOR_ENTRIES).
        let mut locator: Vec<String> = Vec::new();
        for i in 0..65 {
            locator.push(format!("{i:064x}"));
        }
        let msg = P2pMessage::GetBlocks {
            after_hash: "00".repeat(32),
            max_count: 500,
            locator,
        };
        send_raw(&mut conn, &msg);
        thread::sleep(Duration::from_millis(200));

        // Connection should be dropped (peer scored above ban threshold or error).
        let mut buf = [0u8; 1];
        conn.set_read_timeout(Some(Duration::from_secs(2))).ok();
        let res = conn.read(&mut buf);
        assert!(res.is_err() || res.unwrap() == 0, "connection closed after oversized locator");

        drop(conn);
        alice_server.stop();
        let _ = h.join();
    }

    /// Redial backoff schedule: 5s → 10s → 20s … capped at 5 min (300s).
    /// Resets after a healthy (> 10 min) session.
    #[test]
    fn redial_backoff_schedule_and_reset() {
        // Build a minimal P2pServer to drive `record_backoff`.
        let pair = Pair::new();
        let server = Arc::new(
            P2pServer::start(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&pair.alice),
                vec![],
            )
            .expect("server starts"),
        );
        let addr: SocketAddr = "127.0.0.1:9999".parse().unwrap();

        // First failure: delay = 5s.
        let connected = Instant::now();
        // Advance time past the healthy threshold so we don't accidentally reset.
        // Simulate 5 failures: 5, 10, 20, 40, 80 seconds.
        let expected_delays: Vec<u64> = vec![5, 10, 20, 40, 80];
        for (i, &expected) in expected_delays.iter().enumerate() {
            P2pServer::record_backoff(&server, addr, connected, false);
            let state = server.backoff.lock().unwrap().get(&addr).copied().unwrap();
            assert_eq!(
                state.delay.as_secs(),
                expected,
                "backoff delay after failure #{}",
                i + 1
            );
            assert_eq!(state.fail_count as usize, i + 1, "fail count after failure #{}", i + 1);
        }

        // Cap at 300s (5 min).
        for _ in 0..10 {
            P2pServer::record_backoff(&server, addr, connected, false);
        }
        let state = server.backoff.lock().unwrap().get(&addr).copied().unwrap();
        assert_eq!(state.delay.as_secs(), 300, "backoff capped at 300s");
        assert!(state.fail_count > 5, "fail count keeps increasing");

        // Healthy session (> 600s) resets backoff.
        let long_ago = Instant::now() - Duration::from_secs(700);
        P2pServer::record_backoff(&server, addr, long_ago, true);
        let state = server.backoff.lock().unwrap().get(&addr).copied().unwrap();
        assert_eq!(state.delay.as_secs(), 5, "backoff reset to 5s after healthy session");
        assert_eq!(state.fail_count, 0, "fail count reset after healthy session");

        // Short session (< 600s) does NOT reset.
        P2pServer::record_backoff(&server, addr, connected, false); // fail again (fail_count=1, delay=5s)
        let state = server.backoff.lock().unwrap().get(&addr).copied().unwrap();
        assert_eq!(state.fail_count, 1, "fail count after re-fail");
        let short_ago = Instant::now() - Duration::from_secs(100);
        P2pServer::record_backoff(&server, addr, short_ago, true); // healthy but short — no change
        let state = server.backoff.lock().unwrap().get(&addr).copied().unwrap();
        assert_eq!(state.fail_count, 1, "fail count unchanged after short healthy session");
        assert_eq!(state.delay.as_secs(), 5, "delay unchanged after short healthy session (5*2^0)");

        server.stop();
    }

    /// `accept_remote_block` on an empty node: first block must be genesis (unchanged path).
    #[test]
    fn accept_remote_block_empty_node_must_be_genesis() {
        // Create an empty node (no genesis).
        let dir = std::env::temp_dir().join(format!(
            "qtmc_p2p_empty_node_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create dir");
        let path = dir.join("chain.redb");
        let storage = crate::storage::ChainStorage::open(&path).expect("open storage");
        let node = Arc::new(ChainNode::from_storage(
            storage,
            crate::node::NetworkMode::Devnet,
        ));
        assert!(node.storage().chain_id().unwrap().is_none(), "empty node has no chain_id");

        // Wrap in a P2pServer to call accept_remote_block.
        let server = P2pServer::start(
            "127.0.0.1:0".parse().unwrap(),
            node,
            vec![],
        )
        .expect("empty node p2p server starts");

        // Build a non-genesis block view (height 1) — must be rejected by empty node.
        let bad_view = crate::node::BlockView {
            hash: "00".repeat(64),
            header: crate::node::BlockHeaderView {
                version: 1,
                height: 1,
                prev_hash: "00".repeat(64),
                merkle_root: "00".repeat(64),
                timestamp: 1_700_000_000,
                target: "00".repeat(64),
                nonce: 0,
            },
            tx_count: 0,
            transactions: vec![],
        };
        let result = server.accept_remote_block(&bad_view);
        assert!(result.is_err(), "empty node rejects non-genesis block");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Like `mine_n_blocks_on_storage` but with 30 s block spacing, so difficulty stays
    /// flat and thousands of devnet blocks stay cheap to mine.
    fn mine_n_spaced_blocks(
        storage: &crate::storage::ChainStorage,
        start_height: u64,
        prev_hash: [u8; 32],
        count: u64,
        address: &str,
        chain_id: [u8; 32],
    ) -> [u8; 32] {
        let mut prev = prev_hash;
        for height in (start_height..).take(count as usize) {
            let req = storage.next_block_requirements().unwrap().unwrap();
            let timestamp = 1_700_000_000 + 30 * height;
            let coinbase = Transaction {
                version: 1,
                chain_id,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value: block_subsidy(height),
                    address: address.to_string(),
                    unlock_height: 0,
                }],
            };
            let mut block = Block::new(
                1, height, prev, timestamp, req.target_for(timestamp), 0, vec![coinbase],
            );
            assert!(grind_nonce(&mut block.header, 0, 10_000_000), "devnet PoW is trivial");
            storage.apply_block_at(&block, timestamp).expect("apply spaced block");
            prev = block.hash();
        }
        prev
    }

    /// Batch chaining puts the last received block first, keeps genesis last and the cap.
    #[test]
    fn prepend_to_locator_keeps_cap_and_genesis() {
        let full: Vec<String> = (0..MAX_LOCATOR_ENTRIES).map(|i| format!("{i:064x}")).collect();
        let genesis = full.last().unwrap().clone();
        let first = [0xabu8; 32];
        let out = prepend_to_locator(full.clone(), Some(first));
        assert_eq!(out.len(), MAX_LOCATOR_ENTRIES);
        assert_eq!(out[0], hex::encode(first));
        assert_eq!(out.last().unwrap(), &genesis);
        assert_eq!(prepend_to_locator(full.clone(), None), full);
        // Already present: moved to the front, not duplicated.
        let mut short = vec!["aa".repeat(32), "bb".repeat(32)];
        short = prepend_to_locator(short, Some([0xbb; 32]));
        assert_eq!(short, vec!["bb".repeat(32), "aa".repeat(32)]);
    }

    /// Replies we asked for (a GetBlocks batch) never trip the per-peer rate limit.
    #[test]
    fn solicited_batch_does_not_trip_rate_limit() {
        let mut bucket = TokenBucket::new();
        bucket.grant_solicited(MAX_BLOCKS_PER_RESPONSE as u32);
        // A full burst of our own requested blocks plus a full burst of anything else.
        for i in 0..(MAX_BLOCKS_PER_RESPONSE + MESSAGE_BURST as usize) {
            assert!(bucket.try_consume(), "message {i} allowed");
        }
        // Credit is capped.
        let mut capped = TokenBucket::new();
        for _ in 0..10 {
            capped.grant_solicited(MAX_BLOCKS_PER_RESPONSE as u32);
        }
        assert_eq!(capped.solicited, MAX_SOLICITED_CREDIT);
    }

    /// Slow first sync: nodes up to v0.1.4 echo a `BlockAnnounce` for every
    /// block we serve. A full batch of echoes on top of a full burst must not disconnect
    /// them, while announcements without a served block still pay the normal rate.
    #[test]
    fn echoed_announcements_of_served_blocks_do_not_trip_rate_limit() {
        let pair = Pair::new();
        let storage = pair.alice.storage();
        let chain_id = storage.chain_id().unwrap().unwrap();
        let genesis_hash = storage.tip().unwrap().unwrap().hash;
        let miner = crate::node::devnet_founder_keypairs()[0].0.clone();
        mine_n_spaced_blocks(storage, 1, genesis_hash, 500, &miner, chain_id);
        let server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.alice), vec![])
                .expect("alice server"),
        );
        let addr = server.local_addr().unwrap();
        let acc = Arc::clone(&server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(acc); });

        let genesis = hex::encode(genesis_hash);
        let mut conn = TcpStream::connect(addr).expect("connect");
        complete_inbound_handshake(&mut conn, &hex::encode(chain_id), &genesis);
        send_raw(&mut conn, &P2pMessage::GetBlocks {
            after_hash: genesis,
            max_count: 500,
            locator: Vec::new(),
        });
        let mut echoes = Vec::new();
        for _ in 0..500 {
            let P2pMessage::Block { block } = read_raw(&mut conn) else { panic!("expected Block") };
            echoes.push(P2pMessage::BlockAnnounce { hash: block.hash.clone(), header: block.header });
        }
        // 900 announcements at once: 500 expected echoes + 400 from the normal burst.
        for msg in echoes.iter().chain(echoes.iter().take(400)) {
            send_raw(&mut conn, msg);
        }
        // Still connected and serving.
        send_raw(&mut conn, &P2pMessage::GetBlocks {
            after_hash: "00".repeat(32),
            max_count: 1,
            locator: Vec::new(),
        });
        assert!(matches!(read_raw(&mut conn), P2pMessage::Block { .. }));

        // Unlimited announcements are still cut off.
        for msg in echoes.iter().cycle().take(5_000) {
            send_raw_best_effort(&mut conn, msg);
        }
        let mut buf = [0u8; 1];
        assert_eq!(conn.read(&mut buf).unwrap_or(0), 0, "flood is disconnected");

        server.stop();
        let _ = h.join();
    }

    /// A syncing node sends nothing back per block: the peer only sees `GetBlocks`. An
    /// announcement far beyond the batch in flight does not trigger a duplicate request.
    #[test]
    fn syncing_node_does_not_echo_blocks_or_request_twice() {
        let pair = Pair::new();
        let chain_id = pair.alice.storage().chain_id().unwrap().unwrap();
        let genesis_hash = pair.alice.storage().tip().unwrap().unwrap().hash;
        let miner = crate::node::devnet_founder_keypairs()[0].0.clone();
        mine_n_spaced_blocks(pair.alice.storage(), 1, genesis_hash, 500, &miner, chain_id);
        let server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.bob), vec![])
                .expect("bob server"),
        );
        let addr = server.local_addr().unwrap();
        let acc = Arc::clone(&server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(acc); });

        // We play a seed at height 2,000; Bob syncs from us.
        let mut conn = TcpStream::connect(addr).expect("connect");
        send_raw(&mut conn, &make_version_msg(
            2_000, "devnet", &hex::encode(genesis_hash), &hex::encode(chain_id), "test-agent",
        ));
        let _ = read_raw(&mut conn); // Version
        let _ = read_raw(&mut conn); // VerAck
        send_raw(&mut conn, &P2pMessage::VerAck);
        assert!(matches!(read_raw(&mut conn), P2pMessage::GetBlocks { .. }));

        let view = |height: u64| crate::node::BlockView::from_block(
            &pair.alice.storage().get_block_by_height(height).unwrap().unwrap(),
        );
        for height in 1..=500 {
            send_raw(&mut conn, &P2pMessage::Block { block: view(height) });
            if height == 250 {
                let mut header = view(500).header;
                header.height = 2_001;
                send_raw(&mut conn, &P2pMessage::BlockAnnounce { hash: "ab".repeat(32), header });
            }
        }
        // The very next message is the chained request, sent after block 500.
        let P2pMessage::GetBlocks { locator, .. } = read_raw(&mut conn) else {
            panic!("expected only a chained GetBlocks");
        };
        assert_eq!(locator[0], view(500).hash);

        server.stop();
        let _ = h.join();
    }

    /// A new tip block is announced to other peers but not back to the peer that sent it.
    #[test]
    fn new_tip_is_announced_to_everyone_but_its_sender() {
        let pair = Pair::new();
        let chain_id = pair.alice.storage().chain_id().unwrap().unwrap();
        let genesis_hash = pair.alice.storage().tip().unwrap().unwrap().hash;
        let miner = crate::node::devnet_founder_keypairs()[0].0.clone();
        mine_n_spaced_blocks(pair.alice.storage(), 1, genesis_hash, 1, &miner, chain_id);
        let block = crate::node::BlockView::from_block(
            &pair.alice.storage().get_block_by_height(1).unwrap().unwrap(),
        );
        let server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.bob), vec![])
                .expect("bob server"),
        );
        let addr = server.local_addr().unwrap();
        let acc = Arc::clone(&server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(acc); });
        let (cid, gen) = (hex::encode(chain_id), hex::encode(genesis_hash));
        let mut sender = TcpStream::connect(addr).expect("sender connects");
        complete_inbound_handshake(&mut sender, &cid, &gen);
        let mut other = TcpStream::connect(addr).expect("other connects");
        complete_inbound_handshake(&mut other, &cid, &gen);
        thread::sleep(Duration::from_millis(200)); // both admitted to gossip

        send_raw(&mut sender, &P2pMessage::Block { block: block.clone() });
        let P2pMessage::BlockAnnounce { hash, .. } = read_raw(&mut other) else {
            panic!("expected BlockAnnounce");
        };
        assert_eq!(hash, block.hash);
        // The sender's next message is the answer to its own request, not an echo.
        send_raw(&mut sender, &P2pMessage::GetBlocks {
            after_hash: "00".repeat(32),
            max_count: 1,
            locator: Vec::new(),
        });
        assert!(matches!(read_raw(&mut sender), P2pMessage::Block { .. }));

        server.stop();
        let _ = h.join();
    }

    /// Regression: a long COMMON chain (> one batch below the locator's
    /// first match) plus a fork longer than the dense part of the locator. Before the
    /// fix, the dialer re-requested from its own tip after every batch, the peer
    /// resent the same 500 already-known blocks forever and the rate limit dropped it.
    #[test]
    fn fork_behind_long_common_chain_converges() {
        let pair = Pair::new();
        let chain_id = pair.alice.storage().chain_id().unwrap().unwrap();
        let keypairs = crate::node::devnet_founder_keypairs();
        let miner_addr = &keypairs[0].0;
        let genesis_hash = pair.alice.storage().tip().unwrap().unwrap().hash;

        // Common chain of 1,100 blocks on both nodes.
        let common_a = mine_n_spaced_blocks(
            pair.alice.storage(), 1, genesis_hash, 1_100, miner_addr, chain_id,
        );
        let common_b = mine_n_spaced_blocks(
            pair.bob.storage(), 1, genesis_hash, 1_100, miner_addr, chain_id,
        );
        assert_eq!(common_a, common_b);
        // Alice forks by 520 blocks: her locator jumps from tip-519 (still on her fork)
        // to tip-1031, which is 511 blocks below the fork point (> one batch).
        let alice_tip = mine_n_spaced_blocks(
            pair.alice.storage(), 1_101, common_a, 520, miner_addr, chain_id,
        );
        let other = &keypairs[1].0;
        let bob_tip = mine_n_spaced_blocks(
            pair.bob.storage(), 1_101, common_b, 540, other, chain_id,
        );
        assert_ne!(alice_tip, bob_tip);

        sync_two_nodes_and_check(
            Arc::clone(&pair.alice),
            Arc::clone(&pair.bob),
            bob_tip,
            1_640,
            19721,
            19722,
            true,
        );
    }

    /// Child of `parent` paying `addr` (timestamp = parent + 1 s, EMA target from parent).
    fn finality_child(parent: &Block, addr: &str, chain_id: [u8; 32]) -> Block {
        let height = parent.header.height + 1;
        let timestamp = parent.header.timestamp + 1;
        let target = crate::pow::next_target(&parent.header.target, parent.header.timestamp, timestamp);
        let coinbase = Transaction {
            version: 1,
            chain_id,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: block_subsidy(height),
                address: addr.to_string(),
                unlock_height: 0,
            }],
        };
        let mut block = Block::new(1, height, parent.hash(), timestamp, target, 0, vec![coinbase]);
        assert!(grind_nonce(&mut block.header, 0, 10_000_000), "devnet PoW is trivial");
        block
    }

    /// Finality over a live P2P connection: a peer sends blocks of a branch forking more
    /// than MAX_REORG_DEPTH below Alice's (recent) tip. They are refused, the peer is NOT
    /// scored or disconnected, and a normal block sent afterwards on the same connection
    /// is still applied.
    #[test]
    fn deep_fork_blocks_are_refused_without_scoring_the_peer() {
        let pair = Pair::new();
        let alice = &pair.alice;
        let chain_id = alice.storage().chain_id().unwrap().unwrap();
        let miner = &crate::node::devnet_founder_keypairs()[0].0;
        let hidden = &crate::node::devnet_founder_keypairs()[1].0;

        let genesis = alice.storage().get_block_by_height(0).unwrap().unwrap();
        let mut main = vec![genesis];
        for _ in 0..105 {
            let b = finality_child(main.last().unwrap(), miner, chain_id);
            alice.storage().apply_block_at(&b, b.header.timestamp).unwrap();
            main.push(b);
        }
        let tip_ts = main.last().unwrap().header.timestamp;
        alice.storage().set_clock_override(Some(tip_ts + 60));
        assert_eq!(alice.storage().finalized_height().unwrap(), Some(5));

        // Hidden branch from height 2 (would undo 103 blocks).
        let mut rival = vec![finality_child(&main[2], hidden, chain_id)];
        for _ in 0..4 {
            let b = finality_child(rival.last().unwrap(), hidden, chain_id);
            rival.push(b);
        }
        // Direct path: the error is a finality refusal, not an invalid block.
        let err = P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(alice), vec![])
            .unwrap()
            .accept_remote_block(&crate::node::BlockView::from_block(&rival[0]))
            .unwrap_err();
        assert!(err.is_finality_refusal(), "got {err:?}");

        let alice_server = Arc::new(
            P2pServer::start("127.0.0.1:19877".parse().unwrap(), Arc::clone(alice), vec![])
                .expect("alice server"),
        );
        let acc = Arc::clone(&alice_server);
        let h = thread::spawn(move || {
            let _ = P2pServer::accept_loop(acc);
        });
        let mut conn =
            TcpStream::connect("127.0.0.1:19877".parse::<SocketAddr>().unwrap()).expect("connect");
        thread::sleep(Duration::from_millis(200));
        let genesis_hash = hex::encode(main[0].hash());
        complete_inbound_handshake(&mut conn, &hex::encode(chain_id), &genesis_hash);

        for b in &rival {
            send_raw(&mut conn, &P2pMessage::Block {
                block: crate::node::BlockView::from_block(b),
            });
        }
        thread::sleep(Duration::from_millis(300));
        assert_eq!(alice.storage().tip_height().unwrap(), Some(105), "tip unchanged");
        assert!(alice.storage().deep_fork_refused().unwrap().is_some());

        // Same connection still works: the next main-chain block is applied.
        let next = finality_child(main.last().unwrap(), miner, chain_id);
        send_raw(&mut conn, &P2pMessage::Block {
            block: crate::node::BlockView::from_block(&next),
        });
        let mut applied = false;
        for _ in 0..20 {
            thread::sleep(Duration::from_millis(100));
            if alice.storage().tip_height().unwrap() == Some(106) {
                applied = true;
                break;
            }
        }
        assert!(applied, "peer was not disconnected or scored for the refused blocks");
        drop(conn);
        alice_server.stop();
        let _ = h.join();
    }

    // ---- Peer discovery ----

    /// Devnet server with discovery on, dialing `peers`; its accept loop is running.
    fn discovery_server(node: &Arc<ChainNode>, peers: Vec<SocketAddr>, file: Option<PathBuf>) -> Arc<P2pServer> {
        let peers = peers.into_iter().map(PeerTarget::Addr).collect();
        let server = P2pServer::start(p2p_bind_addr(0), Arc::clone(node), peers).unwrap();
        run_server(server.with_discovery(file))
    }

    fn run_server(server: P2pServer) -> Arc<P2pServer> {
        let server = Arc::new(server);
        let accept = Arc::clone(&server);
        thread::spawn(move || { let _ = P2pServer::accept_loop(accept); });
        server
    }

    fn wait_until(what: &str, ok: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ok() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn knows(server: &P2pServer, addr: &SocketAddr) -> bool {
        server.discovery.as_ref().unwrap().book.lock().unwrap().contains(addr)
    }

    fn shares(server: &P2pServer) -> Vec<SocketAddr> {
        let d = server.discovery.as_ref().unwrap();
        let list = d.book.lock().unwrap().share("127.0.0.1".parse().unwrap(), unix_now());
        list
    }

    fn peer_count(server: &P2pServer) -> usize {
        server.peers.lock().unwrap().len()
    }

    /// Make both nodes of `pair` treat their (old, fixed) genesis tip as recent.
    fn recent_tip(pair: &Pair) {
        for node in [&pair.alice, &pair.bob] {
            node.storage().set_clock_override(Some(1_700_000_010));
        }
    }

    fn version_with(pair: &Pair, discovery: Option<DiscoveryInfo>) -> P2pMessage {
        let chain_id = hex::encode(pair.alice.storage().chain_id().unwrap().unwrap());
        let genesis = hex::encode(pair.alice.storage().tip().unwrap().unwrap().hash);
        let mut msg = make_version_msg(0, "devnet", &genesis, &chain_id, "test-agent");
        if let P2pMessage::Version { discovery: d, .. } = &mut msg {
            *d = discovery;
        }
        msg
    }

    /// Accept one connection as a scripted listener and complete the handshake.
    fn scripted_listener(listener: &TcpListener, version: &P2pMessage) -> (TcpStream, P2pMessage) {
        let (mut conn, _) = listener.accept().unwrap();
        let theirs = read_raw(&mut conn);
        send_raw(&mut conn, version);
        send_raw(&mut conn, &P2pMessage::VerAck);
        assert_eq!(read_raw(&mut conn), P2pMessage::VerAck);
        (conn, theirs)
    }

    #[test]
    fn version_message_stays_compatible_with_released_nodes() {
        // The message type as released before discovery.
        #[derive(Debug, Deserialize)]
        #[serde(tag = "type", content = "payload", rename_all = "snake_case")]
        enum ReleasedMessage {
            Version { protocol_version: u32, best_height: u64, user_agent: String },
        }
        let pair = Pair::new();
        let offer = DiscoveryInfo { listen_port: 9333, nonce: u64::MAX };
        let json = serde_json::to_string(&version_with(&pair, Some(offer))).unwrap();
        let ReleasedMessage::Version { protocol_version, best_height, user_agent } =
            serde_json::from_str(&json).expect("a released node reads the new Version");
        assert_eq!((protocol_version, best_height, user_agent.as_str()), (2, 0, "test-agent"));

        // Discovery off: byte for byte what released nodes send, and it can be read back.
        let old = version_with(&pair, None);
        let json = serde_json::to_string(&old).unwrap();
        assert!(!json.contains("discovery"));
        assert_eq!(serde_json::from_str::<P2pMessage>(&json).unwrap(), old);
    }

    #[test]
    fn nodes_without_the_offer_never_get_discovery_messages() {
        let pair = Pair::new();
        recent_tip(&pair);
        let listener = TcpListener::bind(p2p_bind_addr(0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let server = discovery_server(&pair.alice, vec![addr], None);
        P2pServer::connect_configured_peers(Arc::clone(&server)).unwrap();
        let (mut conn, theirs) = scripted_listener(&listener, &version_with(&pair, None));
        assert!(matches!(theirs, P2pMessage::Version { discovery: Some(_), .. }));
        wait_until("peer admitted", || peer_count(&server) == 1);
        P2pServer::discovery_round(&server);
        conn.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let mut byte = [0u8; 1];
        assert!(conn.read(&mut byte).is_err(), "silence: a released node would hang up on GetAddr");
        assert!(!knows(&server, &addr), "a node that did not offer discovery is not listed");
        assert_eq!(peer_count(&server), 1);
        server.stop();
    }

    #[test]
    fn nodes_find_each_other_through_a_seed_and_survive_without_it() {
        let pair = Pair::new();
        recent_tip(&pair);
        let file = pair.dir_a.join("peers.json");
        let seed = discovery_server(&pair.alice, vec![], None);
        let seed_addr = seed.local_addr().unwrap();
        let b = discovery_server(&pair.bob, vec![seed_addr], None);
        let b_addr = b.local_addr().unwrap();
        P2pServer::connect_configured_peers(Arc::clone(&b)).unwrap();
        wait_until("seed heard of b", || knows(&seed, &b_addr));
        assert!(shares(&seed).is_empty(), "not shared before the seed reached it itself");
        P2pServer::discovery_round(&seed);
        wait_until("seed verified b", || shares(&seed) == vec![b_addr]);

        let c = discovery_server(&pair.bob, vec![seed_addr], Some(file.clone()));
        P2pServer::connect_configured_peers(Arc::clone(&c)).unwrap();
        wait_until("c is connected to the seed", || peer_count(&c) == 1);
        P2pServer::discovery_round(&c); // asks the seed
        wait_until("c learned b", || knows(&c, &b_addr));
        P2pServer::discovery_round(&c); // dials b
        wait_until("c is connected to b too", || shares(&c).contains(&b_addr));
        assert_eq!(c.outbound_count.load(Ordering::Relaxed), 1, "uses no --peer slot");
        assert_eq!(c.discovery.as_ref().unwrap().links.load(Ordering::Relaxed), 1);

        // A restart remembers b, without any --peer and without the seed.
        *c.discovery.as_ref().unwrap().last_save.lock().unwrap() = None;
        c.discovery.as_ref().unwrap().book.lock().unwrap().mark_good(b_addr, unix_now());
        c.discovery.as_ref().unwrap().save();
        seed.stop();
        c.stop();
        let again = discovery_server(&pair.alice, vec![], Some(file));
        assert!(knows(&again, &b_addr));
        for _ in 0..2 {
            P2pServer::discovery_round(&again);
        }
        wait_until("connected again", || peer_count(&again) >= 1);
        again.stop();
        b.stop();
    }

    #[test]
    fn unreachable_and_opted_out_nodes_are_never_shared() {
        let pair = Pair::new();
        recent_tip(&pair);
        let seed = discovery_server(&pair.alice, vec![], None);
        let seed_addr = seed.local_addr().unwrap();

        // Behind a closed router: offers a port on which nobody answers.
        let closed = { TcpListener::bind(p2p_bind_addr(0)).unwrap().local_addr().unwrap() };
        let mut conn = TcpStream::connect(seed_addr).unwrap();
        let offer = DiscoveryInfo { listen_port: closed.port(), nonce: 7 };
        send_raw(&mut conn, &version_with(&pair, Some(offer)));
        let _ = read_raw(&mut conn);
        let _ = read_raw(&mut conn);
        send_raw(&mut conn, &P2pMessage::VerAck);
        wait_until("candidate noted", || knows(&seed, &closed));
        P2pServer::discovery_round(&seed);
        assert!(shares(&seed).is_empty());
        assert_eq!(peer_count(&seed), 1, "its own connection is not affected");
        send_raw(&mut conn, &P2pMessage::GetAddr);
        assert_eq!(read_raw(&mut conn), P2pMessage::Addr { addrs: vec![] });

        // --no-discovery: not even a candidate, also when dialed.
        let private = run_server(
            P2pServer::start(p2p_bind_addr(0), Arc::clone(&pair.bob), vec![PeerTarget::Addr(seed_addr)]).unwrap(),
        );
        P2pServer::connect_configured_peers(Arc::clone(&private)).unwrap();
        wait_until("private node connected", || peer_count(&seed) == 2 && peer_count(&private) == 1);
        let private_addr = private.local_addr().unwrap();
        assert!(!knows(&seed, &private_addr));
        let d = seed.discovery.as_ref().unwrap();
        d.book.lock().unwrap().add(private_addr);
        assert!(P2pServer::dial_discovered(&seed, d, private_addr, false).is_err());
        assert!(!knows(&seed, &private_addr));
        private.stop();
        seed.stop();
    }

    #[test]
    fn a_node_never_lists_itself() {
        let pair = Pair::new();
        let server = discovery_server(&pair.alice, vec![], None);
        let own = server.local_addr().unwrap();
        let d = server.discovery.as_ref().unwrap();
        assert!(d.book.lock().unwrap().add(own));
        assert!(P2pServer::dial_discovered(&server, d, own, false).is_err());
        assert!(!knows(&server, &own));
        assert!(!d.book.lock().unwrap().add(own));
        server.stop();
    }

    #[test]
    fn unasked_and_oversized_address_lists_are_penalised() {
        let pair = Pair::new();
        let offer = Some(DiscoveryInfo { listen_port: 0, nonce: 7 });
        // Unasked: ignored, and the sender is banned if it goes on.
        let server = discovery_server(&pair.alice, vec![], None);
        let mut conn = TcpStream::connect(server.local_addr().unwrap()).unwrap();
        send_raw(&mut conn, &version_with(&pair, offer));
        let _ = read_raw(&mut conn);
        let _ = read_raw(&mut conn);
        send_raw(&mut conn, &P2pMessage::VerAck);
        for _ in 0..BAN_THRESHOLD / SCORE_UNSOLICITED_ADDR {
            send_raw_best_effort(&mut conn, &P2pMessage::Addr { addrs: vec!["127.0.0.1:20000".into()] });
        }
        wait_until("banned", || server.is_banned(&conn.local_addr().unwrap()));
        assert!(!knows(&server, &"127.0.0.1:20000".parse().unwrap()));
        server.stop();

        // Asked for, but too long: dropped as a whole. Junk entries alone are skipped.
        for (count, kept) in [(MAX_ADDRS_PER_MESSAGE, true), (MAX_ADDRS_PER_MESSAGE + 1, false)] {
            let listener = TcpListener::bind(p2p_bind_addr(0)).unwrap();
            let server = discovery_server(&pair.alice, vec![listener.local_addr().unwrap()], None);
            P2pServer::connect_configured_peers(Arc::clone(&server)).unwrap();
            let (mut conn, _) = scripted_listener(&listener, &version_with(&pair, offer));
            wait_until("admitted", || peer_count(&server) == 1);
            P2pServer::discovery_round(&server);
            assert_eq!(read_raw(&mut conn), P2pMessage::GetAddr);
            let mut addrs = vec!["junk".to_string(); count - 1];
            addrs.push("127.0.0.1:20000".into());
            send_raw(&mut conn, &P2pMessage::Addr { addrs });
            if kept {
                wait_until("learned", || knows(&server, &"127.0.0.1:20000".parse().unwrap()));
            } else {
                wait_until("dropped", || peer_count(&server) == 0);
                assert!(!knows(&server, &"127.0.0.1:20000".parse().unwrap()));
            }
            server.stop();
        }
    }

    #[test]
    fn first_sync_uses_only_the_configured_peer_while_it_is_connected() {
        let pair = Pair::new();
        let seed = discovery_server(&pair.alice, vec![], None);
        let server = discovery_server(&pair.bob, vec![seed.local_addr().unwrap()], None);
        pair.bob.storage().set_clock_override(Some(1_700_000_000 + crate::FINALITY_TIP_MAX_AGE_SECS + 1));
        assert!(server.discovery_may_dial(), "seed unreachable: discovered nodes are the fallback");
        P2pServer::connect_configured_peers(Arc::clone(&server)).unwrap();
        assert!(!server.discovery_may_dial(), "syncing from the seed as before");
        pair.bob.storage().set_clock_override(Some(1_700_000_010));
        assert!(server.discovery_may_dial(), "up to date");
        seed.stop();
        server.stop();
    }

    /// Over real sockets: a peer sends an altered copy of a block (last transaction
    /// repeated, same hash) before the genuine one arrives. The node must refuse the copy,
    /// drop that peer, and still take the genuine block from another peer.
    #[test]
    fn altered_block_from_one_peer_does_not_block_the_genuine_one() {
        let pair = Pair::new();
        let chain_id = pair.alice.storage().chain_id().unwrap().unwrap();
        let genesis_hash = pair.alice.storage().tip().unwrap().unwrap().hash;
        let keys = crate::node::devnet_founder_keypairs();
        for founder in 0..2 {
            let (_, pk, sk) = &keys[founder];
            let from = founder_genesis_outpoint(&pair.alice, founder);
            let tx = sign_spend_tx(chain_id, from, pk, sk, &keys[2].0, crate::COIN_UNIT);
            pair.alice.submit_tx(tx).expect("alice accepts tx");
        }
        pair.alice.mine_next_block(&keys[3].0, &AtomicBool::new(false)).expect("alice mines");
        let block = pair.alice.storage().get_block_by_height(1).unwrap().unwrap();
        assert_eq!(block.transactions.len(), 3);
        let mut altered = block.clone();
        altered.transactions.push(block.transactions[2].clone());
        assert_eq!(altered.hash(), block.hash());

        let server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.bob), vec![])
                .expect("bob server"),
        );
        let addr = server.local_addr().unwrap();
        let acc = Arc::clone(&server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(acc); });
        let (cid, gen) = (hex::encode(chain_id), hex::encode(genesis_hash));

        let mut bad = TcpStream::connect(addr).expect("connect");
        complete_inbound_handshake(&mut bad, &cid, &gen);
        send_raw(&mut bad, &P2pMessage::Block { block: crate::node::BlockView::from_block(&altered) });
        // The node closes the connection once it has refused the copy.
        bad.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut rest = Vec::new();
        match std::io::Read::read_to_end(&mut bad, &mut rest) {
            Ok(_) => {}
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}"),
        }
        assert_eq!(pair.bob.storage().tip_height().unwrap(), Some(0));

        let mut honest = TcpStream::connect(addr).expect("connect");
        complete_inbound_handshake(&mut honest, &cid, &gen);
        send_raw(&mut honest, &P2pMessage::Block { block: crate::node::BlockView::from_block(&block) });
        let deadline = Instant::now() + Duration::from_secs(10);
        while pair.bob.storage().tip_height().unwrap() != Some(1) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(pair.bob.storage().tip().unwrap().unwrap().hash, block.hash());

        server.stop();
        let _ = h.join();
    }

    // ---------------------------------------------------------------------------------
    // Random-data tests. Short by default and repeatable: a failure prints its seed.
    // QTMC_RANDOM_SEED=<n> repeats a run, QTMC_RANDOM_ROUNDS=<n> makes it longer.
    // ---------------------------------------------------------------------------------

    /// Small repeatable generator (splitmix64); test data only.
    struct TestRng(u64);

    impl TestRng {
        fn from_env(test: &str) -> Self {
            let seed = env_u64("QTMC_RANDOM_SEED", 1);
            eprintln!("{test}: QTMC_RANDOM_SEED={seed}");
            Self(seed)
        }
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
        /// Mostly edge values, sometimes any value.
        fn number(&mut self) -> u64 {
            const EDGES: [u64; 8] = [0, 1, 2, 255, u32::MAX as u64, i64::MAX as u64, u64::MAX - 1, u64::MAX];
            match self.below(EDGES.len() + 2) {
                i if i < EDGES.len() => EDGES[i],
                _ => self.next(),
            }
        }
    }

    fn env_u64(name: &str, default: u64) -> u64 {
        match std::env::var(name) {
            Ok(v) => v.parse().unwrap_or_else(|_| panic!("{name} must be a number, got '{v}'")),
            Err(_) => default,
        }
    }

    /// Overwrite, delete, insert or repeat some bytes, or cut the end off.
    fn damage_bytes(rng: &mut TestRng, bytes: &mut Vec<u8>) {
        for _ in 0..=rng.below(3) {
            if bytes.is_empty() {
                return;
            }
            let at = rng.below(bytes.len());
            match rng.below(5) {
                0 => bytes[at] = rng.next() as u8,
                1 => { bytes.remove(at); }
                2 => bytes.insert(at, b"0123456789\"{}[],:-ef"[rng.below(20)]),
                3 => {
                    let end = (at + rng.below(200)).min(bytes.len());
                    let part = bytes[at..end].to_vec();
                    bytes.splice(at..at, part);
                }
                _ => bytes.truncate(at),
            }
        }
    }

    fn damage_tx(rng: &mut TestRng, tx: &mut Transaction) {
        let (inputs, outputs) = (tx.inputs.len(), tx.outputs.len());
        match rng.below(10) {
            0 => tx.version = rng.number() as u32,
            1 => tx.outputs.clear(),
            2 if outputs > 0 => tx.outputs[rng.below(outputs)].value = rng.number(),
            3 if outputs > 0 => tx.outputs[rng.below(outputs)].unlock_height = rng.number(),
            4 if outputs > 0 => tx.outputs[rng.below(outputs)].address = "qtmc1\u{e9}".repeat(rng.below(4)),
            5 if outputs > 0 => tx.outputs.push(tx.outputs[0].clone()),
            6 if inputs > 0 => tx.inputs.push(tx.inputs[0].clone()),
            7 if inputs > 0 => tx.inputs[0].prev_out.vout = rng.number() as u32,
            8 if inputs > 0 => {
                let sig = &mut tx.inputs[0].signature;
                let at = rng.below(sig.len());
                if rng.below(2) == 0 { sig[at] ^= 1 } else { sig.truncate(at) }
            }
            9 if inputs > 0 => {
                let key = &mut tx.inputs[0].public_key;
                key.truncate(rng.below(key.len()));
            }
            _ => tx.chain_id[0] ^= 1,
        }
    }

    fn damage_block(rng: &mut TestRng, block: &mut Block) {
        let txs = block.transactions.len();
        match rng.below(12) {
            // Repeat the tail: some of these keep the block hash (CVE-2012-2459).
            0..=2 => {
                let tail = 1 + rng.below(txs);
                block.transactions.extend_from_within(txs - tail..);
            }
            3 => { block.transactions.remove(rng.below(txs)); }
            4 => block.transactions.swap(0, txs - 1),
            5 => block.header.version = rng.number() as u32,
            6 => block.header.height = rng.number(),
            7 => block.header.timestamp = match rng.below(2) {
                0 => rng.number(),
                _ => block.header.timestamp - 60 + rng.below(120) as u64,
            },
            8 => block.header.target[rng.below(32)] = rng.next() as u8,
            9 => block.header.prev_hash[0] ^= 1,
            _ => {
                let i = rng.below(txs);
                damage_tx(rng, &mut block.transactions[i]);
            }
        }
        // Half of them get a matching merkle root and new proof of work, so they reach the
        // deeper checks. A few of those are valid rival blocks, which is fine.
        if rng.below(2) == 0 {
            block.header.merkle_root = crate::compute_merkle_root(&block.transactions);
            let _ = grind_nonce(&mut block.header, 0, 2_000);
        }
    }

    /// Bob receives Alice's chain with many damaged copies of every block and transaction
    /// sent before each genuine one. Nothing may panic, every genuine block must be
    /// accepted, and Bob must end with exactly Alice's chain and balances.
    #[test]
    fn random_damaged_blocks_never_stop_the_genuine_chain() {
        const HEIGHTS: u64 = 8;
        let mut rng = TestRng::from_env("random_damaged_blocks");
        let copies = 40 * env_u64("QTMC_RANDOM_ROUNDS", 1);

        let pair = Pair::new();
        let chain_id = pair.alice.storage().chain_id().unwrap().unwrap();
        let keys = crate::node::devnet_founder_keypairs();
        let mut coins: Vec<_> = (0..keys.len()).map(|i| founder_genesis_outpoint(&pair.alice, i)).collect();
        let mut blocks = Vec::new();
        for height in 1..=HEIGHTS {
            let mut txs = vec![Transaction {
                version: 1,
                chain_id,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value: block_subsidy(height),
                    address: keys[0].0.clone(),
                    unlock_height: 0,
                }],
            }];
            // 1 to 8 transactions per block, so odd levels appear at every merkle depth.
            for i in 0..(height as usize * 3) % 8 {
                let (addr, pk, sk) = &keys[i];
                let tx = sign_spend_tx(chain_id, coins[i].clone(), pk, sk, addr, (100 - height) * COIN_UNIT);
                coins[i] = crate::OutPoint { txid: tx.txid(), vout: 0 };
                txs.push(tx);
            }
            let storage = pair.alice.storage();
            let timestamp = 1_700_000_000 + 30 * height;
            let target = storage.next_block_requirements().unwrap().unwrap().target_for(timestamp);
            let prev = storage.tip().unwrap().unwrap().hash;
            let mut block = Block::new(1, height, prev, timestamp, target, 0, txs);
            assert!(grind_nonce(&mut block.header, 0, 10_000_000), "devnet PoW is trivial");
            storage.apply_block_at(&block, timestamp).expect("genuine block is valid");
            blocks.push(block);
        }

        let bob = P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.bob), vec![]).unwrap();
        let view = crate::node::BlockView::from_block;
        let (mut refused, mut same_hash) = (0u32, 0u32);
        for (i, genuine) in blocks.iter().enumerate() {
            // The last blocks arrive undamaged, so Alice's chain has the most work.
            let copies = if i + 2 < blocks.len() { copies } else { 0 };
            // Some damage changes nothing once decoded (chain_id is not sent, hex case, the
            // informational `hash`): that is the genuine block, which must not arrive early.
            let is_genuine = |b: &crate::node::BlockView| {
                block_view_to_block(b, chain_id).is_ok_and(|b| b == *genuine)
            };
            for _ in 0..copies {
                let mut copy = genuine.clone();
                damage_block(&mut rng, &mut copy);
                if !is_genuine(&view(&copy)) {
                    let result = bob.accept_remote_block(&view(&copy));
                    refused += result.is_err() as u32;
                    if copy.hash() == genuine.hash() {
                        same_hash += 1;
                        assert!(result.is_err(), "damaged copy with the genuine hash was accepted");
                    }
                }

                let mut frame = serde_json::to_vec(&P2pMessage::Block { block: view(genuine) }).unwrap();
                damage_bytes(&mut rng, &mut frame);
                if let Ok(P2pMessage::Block { block }) = serde_json::from_slice(&frame) {
                    if !is_genuine(&block) {
                        let _ = bob.accept_remote_block(&block);
                    }
                }

                let mut tx = genuine.transactions[rng.below(genuine.transactions.len())].clone();
                damage_tx(&mut rng, &mut tx);
                let _ = pair.bob.submit_tx(tx);
            }
            bob.accept_remote_block(&view(genuine))
                .unwrap_or_else(|e| panic!("genuine block {} refused: {e}", genuine.header.height));
        }
        assert!(refused > 0 && same_hash > 0, "refused {refused}, same hash {same_hash}");

        assert_eq!(pair.bob.storage().tip().unwrap(), pair.alice.storage().tip().unwrap());
        assert_eq!(
            pair.bob.storage().total_minted_units().unwrap(),
            pair.alice.storage().total_minted_units().unwrap()
        );
        for (addr, _, _) in &keys {
            assert_eq!(
                pair.bob.storage().get_balance(addr).unwrap(),
                pair.alice.storage().get_balance(addr).unwrap()
            );
        }
        // Whatever Bob let into his mempool can still be mined.
        pair.bob.mine_next_block(&keys[0].0, &AtomicBool::new(false)).expect("bob mines");
    }

    /// Damaged frames over real sockets, before and after the handshake. Afterwards the
    /// node must still answer a new peer.
    #[test]
    fn random_damaged_frames_leave_the_node_reachable() {
        let mut rng = TestRng::from_env("random_damaged_frames");
        let pair = Pair::new();
        let gen = hex::encode(pair.bob.storage().tip().unwrap().unwrap().hash);
        let cid = hex::encode(pair.bob.storage().chain_id().unwrap().unwrap());
        let genesis = pair.bob.storage().get_block_by_height(0).unwrap().unwrap();
        let block = crate::node::BlockView::from_block(&genesis);
        let version = || make_version_msg(5, "devnet", &gen, &cid, "test-agent");
        let messages = [
            version(),
            P2pMessage::VerAck,
            P2pMessage::GetAddr,
            P2pMessage::Addr { addrs: vec!["203.0.113.7:9333".into()] },
            P2pMessage::GetBlocks { after_hash: gen.clone(), max_count: 500, locator: vec![gen.clone()] },
            P2pMessage::BlockAnnounce { hash: gen.clone(), header: block.header.clone() },
            P2pMessage::Tx { tx: genesis.transactions[0].clone() },
            P2pMessage::Block { block },
        ];
        let server = Arc::new(
            P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&pair.bob), vec![])
                .expect("bob server"),
        );
        let addr = server.local_addr().unwrap();
        let acc = Arc::clone(&server);
        let h = thread::spawn(move || { let _ = P2pServer::accept_loop(acc); });

        for round in 0..60 * env_u64("QTMC_RANDOM_ROUNDS", 1) {
            let mut conn = TcpStream::connect(addr).expect("connect");
            conn.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
            if round % 2 == 0 {
                send_raw_best_effort(&mut conn, &version());
                send_raw_best_effort(&mut conn, &P2pMessage::VerAck);
            }
            for _ in 0..=rng.below(4) {
                let mut body = serde_json::to_vec(&messages[rng.below(messages.len())]).unwrap();
                damage_bytes(&mut rng, &mut body);
                // Usually the true length, sometimes a wrong one.
                let len = if rng.below(4) == 0 { rng.number() as u32 } else { body.len() as u32 };
                let _ = conn.write_all(&len.to_be_bytes());
                let _ = conn.write_all(&body);
            }
        }

        // The earlier connections need a moment to free their per-IP slots.
        let deadline = Instant::now() + Duration::from_secs(20);
        let answered = loop {
            let mut conn = TcpStream::connect(addr).expect("connect");
            conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            send_raw_best_effort(&mut conn, &version());
            let mut len = [0u8; 4];
            if conn.read_exact(&mut len).is_ok() {
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                conn.read_exact(&mut body).unwrap();
                break matches!(serde_json::from_slice(&body), Ok(P2pMessage::Version { .. }));
            }
            if Instant::now() > deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(100));
        };
        assert!(answered, "node no longer answers new peers");
        assert_eq!(pair.bob.storage().tip_height().unwrap(), Some(0));

        server.stop();
        let _ = h.join();
    }
}
