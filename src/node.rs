#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;

use crate::pow::{difficulty_from_target, grind_parallel, target_to_f64, DEVNET_GENESIS_TARGET};
use crate::storage::{ChainStorage, ChainReorg, StorageError};
use crate::{
    block_subsidy, chain_id_from_genesis_hash, derive_address,
    is_valid_address, validate_spend, Block, ConsensusError, OutPoint, Transaction, TxOutput,
    BLOCKS_PER_MONTH, COINBASE_MATURITY, FOUNDER_MONTHLY_TRANCHE_UNITS, FOUNDER_WALLET_COUNT,
    HALVING_INTERVAL_BLOCKS, MAX_SUPPLY_UNITS, VESTING_MONTHS,
};

/// Nonce attempts per thread between stop/tip/refresh checks while mining.
const MINING_CHUNK_ITERS: u64 = 20_000;
/// Rebuild the block template (timestamp, target, mempool) at least this often.
const MINING_TEMPLATE_REFRESH_SECS: u64 = 5;
/// Headroom kept below `max_block_bytes` while building a block template. Two effects
/// make the final mined block slightly larger than the incremental estimate measured
/// during selection: (1) the `nonce` grows from `0` while grinding, and (2) the real
/// coinbase carries `subsidy + selected_fees` whose JSON value can be a few digits
/// longer than the placeholder coinbase's `subsidy`-only value used to compute
/// `base_len`. The margin covers both so the block ground from a template that
/// measured within the limit still passes the `apply_block_at` size check.
const BLOCK_TEMPLATE_SIZE_MARGIN: usize = 256;

/// Maximum number of transactions held in the in-memory mempool (DoS limit).
const MAX_MEMPOOL_TXS: usize = 10_000;
/// Maximum total byte size of all transactions in the in-memory mempool (DoS limit).
const MAX_MEMPOOL_BYTES: usize = 50_000_000; // 50 MB

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    Mainnet,
    Devnet,
}

impl NetworkMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Devnet => "devnet",
        }
    }
}

#[derive(Debug, Error)]
pub enum NodeError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Consensus(#[from] ConsensusError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid genesis manifest: {0}")]
    InvalidGenesisManifest(String),
    #[error("mainnet --bootstrap-genesis requires --genesis-manifest <path>")]
    MissingGenesisManifest,
    #[error("--devnet cannot be combined with --genesis-manifest")]
    DevnetManifestConflict,
    #[error("chain has not been bootstrapped yet (no genesis block)")]
    ChainNotInitialized,
    #[error("invalid hex parameter '{field}': {reason}")]
    InvalidHex {
        field: &'static str,
        reason: String,
    },
    #[error("invalid PQC address format")]
    InvalidAddress,
    #[error("referenced UTXO does not exist or was already spent: {0:?}")]
    MissingUtxo(OutPoint),
    #[error("UTXO already spent by a pending mempool transaction: {0:?}")]
    MempoolConflict(OutPoint),
    #[error("block mining was interrupted before a valid block was found")]
    MiningInterrupted,
    #[error("transaction already in mempool")]
    DuplicateTransaction,
    #[error("mempool is full ({max} transactions)")]
    MempoolFull { max: usize },
    #[error("mempool byte limit exceeded ({got} bytes, maximum {max})")]
    MempoolByteLimitExceeded { got: usize, max: usize },
    /// Transaction fee is below the minimum relay fee policy threshold.
    /// Not consensus: blocks may still include zero-fee transactions.
    #[error("transaction fee {fee} below minimum relay fee {min_fee} for {tx_size}-byte tx (< 1 unit/byte)")]
    FeeBelowMinimum {
        fee: u64,
        min_fee: u64,
        tx_size: usize,
    },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GenesisManifest {
    pub network: String,
    pub algorithm: String,
    /// Fixed Unix timestamp (seconds) of Block 0. Required: every node bootstrapping from the
    /// same manifest must compute the identical genesis block hash.
    pub genesis_timestamp: u64,
    pub founders: Vec<FounderManifestEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FounderManifestEntry {
    pub wallet_index: usize,
    pub address: String,
    pub public_key_hex: String,
}

/// Canonical mainnet Block 0 hash (mainnet launch, 2026-12-12). Every mainnet node must
/// rebuild Block 0 from the embedded `genesis/mainnet_genesis.json` and refuse to
/// start unless the hash equals this value.
pub const MAINNET_GENESIS_HASH: [u8; 32] = [
    0x70, 0x9f, 0x4d, 0xaf, 0x24, 0x12, 0xe5, 0xb7,
    0x12, 0x98, 0x38, 0xfb, 0x73, 0x66, 0x39, 0xc9,
    0xdd, 0xc8, 0xaf, 0x30, 0x76, 0xcb, 0xf9, 0xcf,
    0x14, 0xe1, 0x40, 0x9f, 0x5d, 0x70, 0xe8, 0x2c,
];

/// Parsed contents of the committed `genesis/mainnet_genesis.json` (addresses +
/// timestamp only; no public keys or secrets).
#[derive(Debug, Clone, Deserialize)]
pub struct EmbeddedGenesis {
    pub network: String,
    pub genesis_timestamp: u64,
    pub founder_addresses: Vec<String>,
    pub expected_block0_hash: String,
}

/// Load and validate the committed embedded mainnet genesis from
/// `genesis/mainnet_genesis.json` (compiled into the binary via `include_str!`).
///
/// Validates: `network == "mainnet"`, exactly `FOUNDER_WALLET_COUNT` addresses,
/// each passing `is_valid_address`, no duplicates, `genesis_timestamp` in range,
/// and `expected_block0_hash == MAINNET_GENESIS_HASH`.
pub fn load_embedded_genesis() -> Result<LoadedGenesisManifest, NodeError> {
    let raw = include_str!("../genesis/mainnet_genesis.json");
    let genesis: EmbeddedGenesis = serde_json::from_str(raw).map_err(|e| {
        NodeError::InvalidGenesisManifest(format!("embedded genesis JSON invalid: {e}"))
    })?;

    if genesis.network != "mainnet" {
        return Err(NodeError::InvalidGenesisManifest(format!(
            "embedded genesis network must be 'mainnet', got '{}'",
            genesis.network
        )));
    }

    if !(MIN_GENESIS_TIMESTAMP..=MAX_GENESIS_TIMESTAMP).contains(&genesis.genesis_timestamp) {
        return Err(NodeError::InvalidGenesisManifest(format!(
            "embedded genesis_timestamp {} outside accepted range {MIN_GENESIS_TIMESTAMP}..={MAX_GENESIS_TIMESTAMP}",
            genesis.genesis_timestamp
        )));
    }

    if genesis.founder_addresses.len() != FOUNDER_WALLET_COUNT {
        return Err(NodeError::InvalidGenesisManifest(format!(
            "expected {FOUNDER_WALLET_COUNT} founder addresses, found {}",
            genesis.founder_addresses.len()
        )));
    }

    let mut seen = HashSet::with_capacity(FOUNDER_WALLET_COUNT);
    let mut addresses: Vec<String> = Vec::with_capacity(FOUNDER_WALLET_COUNT);
    for addr in &genesis.founder_addresses {
        if !is_valid_address(addr) {
            return Err(NodeError::InvalidGenesisManifest(format!(
                "invalid founder address '{addr}'"
            )));
        }
        if !seen.insert(addr.clone()) {
            return Err(NodeError::InvalidGenesisManifest(format!(
                "duplicate founder address '{addr}'"
            )));
        }
        addresses.push(addr.clone());
    }

    let expected_hash = hex::decode(&genesis.expected_block0_hash).map_err(|e| {
        NodeError::InvalidGenesisManifest(format!("invalid expected_block0_hash hex: {e}"))
    })?;
    if expected_hash.as_slice() != MAINNET_GENESIS_HASH {
        return Err(NodeError::InvalidGenesisManifest(
            "embedded expected_block0_hash does not equal MAINNET_GENESIS_HASH".to_string(),
        ));
    }

    let arr: [String; FOUNDER_WALLET_COUNT] = addresses.try_into().map_err(|_| {
        NodeError::InvalidGenesisManifest("failed to collect founder addresses".to_string())
    })?;
    Ok(LoadedGenesisManifest {
        founder_addresses: arr,
        genesis_timestamp: genesis.genesis_timestamp,
    })
}

/// Build the canonical mainnet Genesis Block (Block 0) from the embedded genesis
/// and `MAINNET_GENESIS_TARGET`, returning the block. Refuses to build unless the
/// resulting hash equals `MAINNET_GENESIS_HASH`.
pub fn build_mainnet_genesis_block() -> Result<Block, NodeError> {
    let loaded = load_embedded_genesis()?;
    let genesis_block = crate::build_genesis_block(
        &loaded.founder_addresses,
        loaded.genesis_timestamp,
        crate::pow::MAINNET_GENESIS_TARGET,
    )
    .map_err(NodeError::Consensus)?;
    if genesis_block.hash() != MAINNET_GENESIS_HASH {
        return Err(NodeError::InvalidGenesisManifest(format!(
            "built Block 0 hash {} does not equal embedded MAINNET_GENESIS_HASH {}",
            hex::encode(genesis_block.hash()),
            hex::encode(MAINNET_GENESIS_HASH)
        )));
    }
    Ok(genesis_block)
}

/// Deterministic `--devnet` founder keypairs derived from fixed test seeds.
/// NEVER used on mainnet.
pub fn devnet_founder_keypairs() -> Vec<(String, ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey)> {
    (0..FOUNDER_WALLET_COUNT)
        .map(|idx| {
            let seed: [u8; 32] = Sha256::digest(format!("QTMC_DEVNET_FOUNDER_{idx}")).into();
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
            let pk_bytes = pk.clone().into_bytes();
            let addr = derive_address(&pk_bytes);
            (addr, pk, sk)
        })
        .collect()
}

/// Return the 10 deterministic `--devnet` founder addresses.
pub fn devnet_founder_addresses() -> [String; FOUNDER_WALLET_COUNT] {
    let keypairs = devnet_founder_keypairs();
    std::array::from_fn(|i| keypairs[i].0.clone())
}

/// Validated contents of a mainnet genesis manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedGenesisManifest {
    pub founder_addresses: [String; FOUNDER_WALLET_COUNT],
    pub genesis_timestamp: u64,
}

/// Earliest accepted manifest `genesis_timestamp` (2023-11-14) and latest (year 2100).
/// The upper bound catches millisecond timestamps pasted by mistake.
pub const MIN_GENESIS_TIMESTAMP: u64 = 1_700_000_000;
pub const MAX_GENESIS_TIMESTAMP: u64 = 4_102_444_800;

/// Load and validate a custom-chain genesis manifest (`--genesis-manifest`).
pub fn load_genesis_manifest(path: &Path) -> Result<LoadedGenesisManifest, NodeError> {
    let raw = std::fs::read_to_string(path)?;
    let manifest: GenesisManifest = serde_json::from_str(&raw)?;

    if !(MIN_GENESIS_TIMESTAMP..=MAX_GENESIS_TIMESTAMP).contains(&manifest.genesis_timestamp) {
        return Err(NodeError::InvalidGenesisManifest(format!(
            "genesis_timestamp {} outside accepted range {MIN_GENESIS_TIMESTAMP}..={MAX_GENESIS_TIMESTAMP} (Unix seconds)",
            manifest.genesis_timestamp
        )));
    }

    if manifest.algorithm != "ML-DSA-65" {
        return Err(NodeError::InvalidGenesisManifest(format!(
            "expected algorithm ML-DSA-65, got {}",
            manifest.algorithm
        )));
    }
    if manifest.founders.len() != FOUNDER_WALLET_COUNT {
        return Err(NodeError::InvalidGenesisManifest(format!(
            "expected {FOUNDER_WALLET_COUNT} founders, found {}",
            manifest.founders.len()
        )));
    }

    let mut seen = HashSet::with_capacity(FOUNDER_WALLET_COUNT);
    let mut addresses = Vec::with_capacity(FOUNDER_WALLET_COUNT);

    for entry in &manifest.founders {
        if !is_valid_address(&entry.address) {
            return Err(NodeError::InvalidGenesisManifest(format!(
                "invalid founder address '{}'",
                entry.address
            )));
        }
        let pk_bytes = hex::decode(&entry.public_key_hex).map_err(|e| {
            NodeError::InvalidGenesisManifest(format!(
                "invalid public_key_hex for wallet {}: {e}",
                entry.wallet_index
            ))
        })?;
        if pk_bytes.len() != ml_dsa_65::PK_LEN {
            return Err(NodeError::InvalidGenesisManifest(format!(
                "invalid ML-DSA-65 public key length {} for wallet {}",
                pk_bytes.len(),
                entry.wallet_index
            )));
        }
        let derived = derive_address(&pk_bytes);
        if derived != entry.address {
            return Err(NodeError::InvalidGenesisManifest(format!(
                "public key does not match address '{}' for wallet {}",
                entry.address, entry.wallet_index
            )));
        }
        if !seen.insert(entry.address.clone()) {
            return Err(NodeError::InvalidGenesisManifest(format!(
                "duplicate founder address '{}'",
                entry.address
            )));
        }
        addresses.push(entry.address.clone());
    }

    let arr: [String; FOUNDER_WALLET_COUNT] = addresses.try_into().map_err(|_| {
        NodeError::InvalidGenesisManifest("failed to collect founder addresses".to_string())
    })?;
    Ok(LoadedGenesisManifest {
        founder_addresses: arr,
        genesis_timestamp: manifest.genesis_timestamp,
    })
}

#[derive(Debug, Default)]
struct Mempool {
    txs: Vec<Transaction>,
    txids: HashSet<[u8; 32]>,
    spent_outpoints: HashSet<OutPoint>,
    /// Running total of `serialized_size()` over all `txs`, for byte-limit accounting.
    total_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainInfoResponse {
    pub network: String,
    pub chain_id: String,
    pub tip_height: Option<u64>,
    pub tip_hash: Option<String>,
    pub total_minted_units: u64,
    pub max_supply_units: u64,
    pub mempool_size: usize,
    /// `true` while finality (max reorg depth) is enforced: tip under 2 h old and no
    /// `--allow-deep-reorg`.
    #[serde(default)]
    pub finality_active: bool,
    /// Lowest height a reorg may still fork at (`tip - MAX_REORG_DEPTH`) when enforced.
    #[serde(default)]
    pub finalized_height: Option<u64>,
}

/// Read-only network health for monitoring and alerts (`get_network_health`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetworkHealthResponse {
    pub tip_height: u64,
    pub tip_hash: String,
    pub tip_timestamp: u64,
    /// Node clock when computed.
    pub now: u64,
    pub secs_since_last_block: u64,
    /// Active-chain blocks with a timestamp in the last hour (target ~120).
    pub blocks_last_hour: u64,
    /// Estimated network hashrate (H/s) from cumulative work over the last 1 h / 24 h.
    pub hashrate_1h_hps: Option<f64>,
    pub hashrate_24h_hps: Option<f64>,
    /// `hashrate_1h / hashrate_24h` (1.0 = steady; < 0.5 trips `hashrate_drop`).
    pub hashrate_ratio: Option<f64>,
    /// Largest single miner (coinbase output[0]) over the last `miner_window_blocks`.
    pub top_miner_address: Option<String>,
    pub top_miner_share: Option<f64>,
    pub miner_window_blocks: u64,
    pub finality_active: bool,
    pub finalized_height: Option<u64>,
    pub max_reorg_depth: u64,
    /// Most recent heavier branch refused by finality (hidden chain, or we were isolated).
    pub deep_fork_refused: Option<crate::storage::DeepForkRefusal>,
    /// Alert codes currently tripped: `no_block_10m`, `hashrate_drop`, `majority_miner`,
    /// `deep_fork_refused` (refusal in the last 24 h).
    pub alerts: Vec<String>,
}

/// Alert: no new block for this long.
pub const ALERT_NO_BLOCK_SECS: u64 = 600;
/// Alert: 1 h hashrate below this fraction of the 24 h hashrate.
pub const ALERT_HASHRATE_RATIO: f64 = 0.5;
/// Alert: one miner found more than this share of the last `ALERT_MINER_WINDOW` blocks.
pub const ALERT_MINER_SHARE: f64 = 0.5;
/// Block window for the majority-miner alert.
pub const ALERT_MINER_WINDOW: u64 = 500;
/// A finality refusal keeps the `deep_fork_refused` alert on for this long.
pub const ALERT_DEEP_FORK_SECS: u64 = 86_400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockHeaderView {
    pub version: u32,
    pub height: u64,
    pub prev_hash: String,
    pub merkle_root: String,
    pub timestamp: u64,
    pub target: String,
    pub nonce: u64,
}

impl BlockHeaderView {
    /// Deterministic SHA-256 block id (header hash), mirroring [`crate::BlockHeader::hash`].
    /// The view fields are hex-encoded, so they are decoded before hashing.
    pub fn hash(&self) -> Result<[u8; 32], crate::node::NodeError> {
        let prev_hash = decode_hex32(&self.prev_hash, "prev_hash")?;
        let merkle_root = decode_hex32(&self.merkle_root, "merkle_root")?;
        let target = decode_hex32(&self.target, "target")?;
        let mut hasher = Sha256::new();
        hasher.update(b"QTMC_BLOCK_V2");
        hasher.update(self.version.to_le_bytes());
        hasher.update(self.height.to_le_bytes());
        hasher.update(prev_hash);
        hasher.update(merkle_root);
        hasher.update(self.timestamp.to_le_bytes());
        hasher.update(target);
        hasher.update(self.nonce.to_le_bytes());
        Ok(hasher.finalize().into())
    }
}

/// Decode a hex-encoded 32-byte value into `[u8; 32]`.
fn decode_hex32(hex_str: &str, field: &'static str) -> Result<[u8; 32], crate::node::NodeError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| crate::node::NodeError::InvalidHex { field, reason: e.to_string() })?;
    bytes
        .try_into()
        .map_err(|_| crate::node::NodeError::InvalidHex {
            field,
            reason: "must be 32 bytes".to_string(),
        })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxInputView {
    pub prev_txid: String,
    pub prev_vout: u32,
    pub public_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxOutputView {
    pub value: u64,
    pub address: String,
    pub unlock_height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionView {
    pub txid: String,
    pub version: u32,
    pub inputs: Vec<TxInputView>,
    pub outputs: Vec<TxOutputView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockView {
    pub hash: String,
    pub header: BlockHeaderView,
    pub tx_count: usize,
    pub transactions: Vec<TransactionView>,
}

impl BlockView {
    pub fn from_block(block: &Block) -> Self {
        Self {
            hash: hex::encode(block.hash()),
            header: BlockHeaderView {
                version: block.header.version,
                height: block.header.height,
                prev_hash: hex::encode(block.header.prev_hash),
                merkle_root: hex::encode(block.header.merkle_root),
                timestamp: block.header.timestamp,
                target: hex::encode(block.header.target),
                nonce: block.header.nonce,
            },
            tx_count: block.transactions.len(),
            transactions: block
                .transactions
                .iter()
                .enumerate()
                .map(|(idx, tx)| TransactionView {
                    txid: if idx == 0 {
                        hex::encode(tx.coinbase_txid(block.header.height))
                    } else {
                        hex::encode(tx.txid())
                    },
                    version: tx.version,
                    inputs: tx
                        .inputs
                        .iter()
                        .map(|inp| TxInputView {
                            prev_txid: hex::encode(inp.prev_out.txid),
                            prev_vout: inp.prev_out.vout,
                            public_key_hex: hex::encode(&inp.public_key),
                            signature_hex: hex::encode(&inp.signature),
                        })
                        .collect(),
                    outputs: tx
                        .outputs
                        .iter()
                        .map(|out| TxOutputView {
                            value: out.value,
                            address: out.address.clone(),
                            unlock_height: out.unlock_height,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BalanceResponse {
    pub address: String,
    pub spendable: u64,
    pub locked: u64,
    pub total: u64,
    pub current_height: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UtxoView {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub address: String,
    pub unlock_height: u64,
    pub spendable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VestingScheduleResponse {
    pub address: String,
    pub current_height: Option<u64>,
    pub spendable: u64,
    pub locked: u64,
    pub total: u64,
    pub tranches: Vec<UtxoView>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ValidateAddressResponse {
    pub address: String,
    pub valid: bool,
    pub prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubmitTxResponse {
    pub txid: String,
    pub accepted: bool,
    pub mempool_size: usize,
}

/// Read-only network/supply/vesting/halving/difficulty stats in one cheap call.
/// All amounts are in base units (`1 coin = 10^8` base units); floats are `f64`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SupplyStatsResponse {
    pub network: String,
    pub tip_height: u64,
    pub tip_hash: String,
    pub tip_timestamp: u64,
    pub max_supply_units: u64,
    pub total_minted_units: u64,
    pub premine_units: u64,
    pub mined_pow_units: u64,
    pub remaining_units: u64,
    pub founder_locked_units: u64,
    pub immature_coinbase_units: u64,
    pub circulating_units: u64,
    pub current_subsidy_units: u64,
    pub halving_interval_blocks: u64,
    pub halvings_done: u64,
    pub next_halving_height: u64,
    pub blocks_to_next_halving: u64,
    pub next_founder_unlock_height: Option<u64>,
    pub next_founder_unlock_units: u64,
    pub current_target: String,
    pub difficulty: f64,
    pub avg_block_time_secs: Option<f64>,
    pub est_hashrate_hps: Option<f64>,
    pub stats_window_blocks: u64,
}

/// Read-only miner-share stats for the active chain: group the last `N` blocks
/// (excluding Block 0) by coinbase output[0] address.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MinerEntry {
    pub address: String,
    pub blocks: u64,
    pub share: f64,
}

/// Miner-share stats for a block window. `share = blocks / window_blocks`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MinerStatsResponse {
    pub tip_height: u64,
    pub window_blocks: u64,
    pub miners: Vec<MinerEntry>,
}

/// Cache key for `get_miner_stats`: (tip hash, clamped block count).
type MinerStatsCacheKey = ([u8; 32], u64);

/// Stateful Quantum Cash node coordinating `ChainStorage` and the in-memory mempool.
pub struct ChainNode {
    storage: ChainStorage,
    network: NetworkMode,
    mempool: Mutex<Mempool>,
    chain_id: Mutex<Option<[u8; 32]>>,
    max_mempool_txs: usize,
    max_mempool_bytes: usize,
    /// Maximum transactions in a mined block, including the coinbase. Defaults to
    /// `crate::MAX_BLOCK_TXS` (a consensus constant enforced by `apply_block_at`).
    max_block_txs: usize,
    /// Maximum serialized size of a mined block in bytes, measured as
    /// `serde_json::to_vec(&block).len()` — the same measurement `apply_block_at`
    /// enforces as `crate::MAX_BLOCK_BYTES`. Defaults to that consensus constant.
    max_block_bytes: usize,
    /// Channel used to relay accepted transactions to the P2P server for gossip.
    /// `None` unless wired via [`ChainNode::with_relay_tx`] in `main.rs`.
    relay_tx: Option<mpsc::Sender<Transaction>>,
    /// Tip-hash keyed cache for `get_supply_stats`. Recomputed only when the tip changes.
    supply_stats_cache: Mutex<Option<([u8; 32], SupplyStatsResponse)>>,
    /// (tip hash, clamped block count) keyed cache for `get_miner_stats`.
    miner_stats_cache: Mutex<Option<(MinerStatsCacheKey, MinerStatsResponse)>>,
}

impl ChainNode {
    /// Open persistent storage at `<data_dir>/chain.redb`.
    pub fn open(data_dir: impl AsRef<Path>, network: NetworkMode) -> Result<Self, NodeError> {
        Self::open_with_options(data_dir, network, false)
    }

    /// Like [`open`](Self::open). `allow_deep_reorg` (`--allow-deep-reorg`) turns finality
    /// off for this run and forgets earlier finality refusals, so a node that was cut off
    /// from the network can switch back to the heavier public chain. Use it once.
    pub fn open_with_options(
        data_dir: impl AsRef<Path>,
        network: NetworkMode,
        allow_deep_reorg: bool,
    ) -> Result<Self, NodeError> {
        let db_path = data_dir.as_ref().join("chain.redb");
        let storage = ChainStorage::open(db_path)?;
        if allow_deep_reorg {
            storage.set_allow_deep_reorg(true);
            let cleared = storage.clear_finality_rejections()?;
            eprintln!(
                "WARNING finality: --allow-deep-reorg is ON for this run: this node will follow \
                 the heaviest chain even if that undoes more than {} blocks ({cleared} refused \
                 block(s) forgotten). Restart WITHOUT the flag once it has resynced.",
                crate::MAX_REORG_DEPTH
            );
        }
        Self::check_and_repair_store(&storage)?;
        Ok(Self {
            storage,
            network,
            mempool: Mutex::new(Mempool::default()),
            chain_id: Mutex::new(None),
            max_mempool_txs: MAX_MEMPOOL_TXS,
            max_mempool_bytes: MAX_MEMPOOL_BYTES,
            max_block_txs: crate::MAX_BLOCK_TXS,
            max_block_bytes: crate::MAX_BLOCK_BYTES,
            relay_tx: None,
            supply_stats_cache: Mutex::new(None),
            miner_stats_cache: Mutex::new(None),
        })
    }

    /// Startup check: make sure the active tip and the recent active chain are fully
    /// indexed (repairing the damage left by the pre-fix block-race bug), then run fork
    /// choice once so a node that was stuck behind a heavier branch switches to it.
    /// A store whose active chain cannot be read at all is refused with a clear error.
    fn check_and_repair_store(storage: &ChainStorage) -> Result<(), NodeError> {
        let report = storage.repair_chain_state().map_err(|e| {
            eprintln!(
                "storage: startup check failed ({e}); the chain database is damaged. \
                 Resync this node on a fresh data volume (keep the old one as a backup)."
            );
            NodeError::Storage(e)
        })?;
        if !report.is_empty() {
            eprintln!(
                "storage: startup repair: restored {} block index entr(ies), {} work entr(ies), \
                 cleared {} wrong flag(s), forgot {} invalid mark(s), best tip recomputed: {}",
                report.restored_blocks.len(),
                report.restored_work.len(),
                report.cleared_flags.len(),
                report.forgotten_invalid,
                report.best_tip_recomputed
            );
        }
        match storage.activate_best_chain() {
            Ok(Some(reorg)) => eprintln!(
                "storage: startup fork choice switched to the heavier chain: tip {} at height {} \
                 ({} block(s) undone, {} applied)",
                reorg.new_tip.as_ref().map(|t| hex::encode(t.hash)).unwrap_or_default(),
                reorg.new_tip.as_ref().map(|t| t.height).unwrap_or(0),
                reorg.undone_blocks.len(),
                reorg.applied_blocks.len()
            ),
            Ok(None) => {}
            Err(e) => eprintln!("storage: startup fork choice rejected a candidate: {e}"),
        }
        Ok(())
    }

    /// Test-only constructor with custom mempool and block limits (production keeps
    /// the consensus defaults from `open`).
    #[cfg(test)]
    pub fn open_with_limits(
        data_dir: impl AsRef<Path>,
        network: NetworkMode,
        max_mempool_txs: usize,
        max_mempool_bytes: usize,
        max_block_txs: usize,
        max_block_bytes: usize,
    ) -> Result<Self, NodeError> {
        let db_path = data_dir.as_ref().join("chain.redb");
        let storage = ChainStorage::open(db_path)?;
        Ok(Self {
            storage,
            network,
            mempool: Mutex::new(Mempool::default()),
            chain_id: Mutex::new(None),
            max_mempool_txs,
            max_mempool_bytes,
            max_block_txs,
            max_block_bytes,
            relay_tx: None,
            supply_stats_cache: Mutex::new(None),
            miner_stats_cache: Mutex::new(None),
        })
    }

    /// Test-only constructor wrapping an existing `ChainStorage` (shared genesis for P2P tests).
    #[cfg(test)]
    pub fn from_storage(storage: ChainStorage, network: NetworkMode) -> Self {
        let chain_id = storage.chain_id().ok().flatten();
        Self {
            storage,
            network,
            mempool: Mutex::new(Mempool::default()),
            chain_id: Mutex::new(chain_id),
            max_mempool_txs: MAX_MEMPOOL_TXS,
            max_mempool_bytes: MAX_MEMPOOL_BYTES,
            max_block_txs: crate::MAX_BLOCK_TXS,
            max_block_bytes: crate::MAX_BLOCK_BYTES,
            relay_tx: None,
            supply_stats_cache: Mutex::new(None),
            miner_stats_cache: Mutex::new(None),
        }
    }

    pub fn network(&self) -> NetworkMode {
        self.network
    }

    /// Wire a P2P relay channel so accepted transactions are gossiped to peers.
    /// Called once from `main.rs` after both `ChainNode` and `P2pServer` exist
    /// (avoids a circular `Arc<ChainNode>` / `Arc<P2pServer>`).
    pub fn with_relay_tx(mut self, relay_tx: mpsc::Sender<Transaction>) -> Self {
        self.relay_tx = Some(relay_tx);
        self
    }

    pub fn storage(&self) -> &ChainStorage {
        &self.storage
    }

    /// Bootstrap Block 0 if the chain has no tip yet.
    ///
    /// Returns `Ok(true)` if genesis was newly written, or `Ok(false)` if already present.
    ///
    /// On `Mainnet` the canonical Block 0 is built from the committed embedded
    /// `genesis/mainnet_genesis.json` (compiled into the binary via `include_str!`),
    /// so `--bootstrap-genesis` no longer requires `--genesis-manifest`. An explicit
    /// `--genesis-manifest` is still accepted as an override but must produce the
    /// same `MAINNET_GENESIS_HASH` or bootstrapping is refused.
    pub fn bootstrap_genesis(&self, manifest_path: Option<&Path>) -> Result<bool, NodeError> {
        if self.storage.tip()?.is_some() {
            return Ok(false);
        }

        // Mainnet Block 0 is fully determined by the embedded genesis; devnet is
        // local-only and stamps the current time.
        let (founder_addresses, timestamp, genesis_target) = match self.network {
            NetworkMode::Devnet => {
                if manifest_path.is_some() {
                    return Err(NodeError::DevnetManifestConflict);
                }
                (
                    devnet_founder_addresses(),
                    current_unix_timestamp(),
                    DEVNET_GENESIS_TARGET,
                )
            }
            NetworkMode::Mainnet => {
                let loaded = match manifest_path {
                    Some(path) => {
                        // Explicit --genesis-manifest override: must match the embedded
                        // mainnet hash exactly on mainnet.
                        let loaded = load_genesis_manifest(path)?;
                        let block = crate::build_genesis_block(
                            &loaded.founder_addresses,
                            loaded.genesis_timestamp,
                            crate::pow::MAINNET_GENESIS_TARGET,
                        )
                        .map_err(NodeError::Consensus)?;
                        if block.hash() != MAINNET_GENESIS_HASH {
                            return Err(NodeError::InvalidGenesisManifest(format!(
                                "--genesis-manifest Block 0 hash {} does not equal embedded MAINNET_GENESIS_HASH {}",
                                hex::encode(block.hash()),
                                hex::encode(MAINNET_GENESIS_HASH)
                            )));
                        }
                        loaded
                    }
                    None => load_embedded_genesis()?,
                };
                (
                    loaded.founder_addresses,
                    loaded.genesis_timestamp,
                    crate::pow::MAINNET_GENESIS_TARGET,
                )
            }
        };

        // Single Block 0 builder: use crate::build_genesis_block so there is one
        // canonical builder instead of two copies.
        let genesis_block = crate::build_genesis_block(&founder_addresses, timestamp, genesis_target)
            .map_err(NodeError::Consensus)?;
        // Refuse to start: built Block 0 hash must equal MAINNET_GENESIS_HASH on mainnet.
        if self.network == NetworkMode::Mainnet && genesis_block.hash() != MAINNET_GENESIS_HASH {
            return Err(NodeError::InvalidGenesisManifest(format!(
                "built Block 0 hash {} does not equal embedded MAINNET_GENESIS_HASH {}",
                hex::encode(genesis_block.hash()),
                hex::encode(MAINNET_GENESIS_HASH)
            )));
        }
        self.storage.apply_block(&genesis_block)?;
        let genesis_hash = genesis_block.hash();
        let derived = chain_id_from_genesis_hash(&genesis_hash);
        *self.chain_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(derived);
        Ok(true)
    }

    /// Refuse to start when an existing data dir's stored Block 0 hash differs from
    /// `MAINNET_GENESIS_HASH` on mainnet. Always verifies Block 0 (not just when
    /// tip.height == 0), so production chains are also protected against genesis tampering.
    /// Returns `Ok(())` when the stored genesis matches or when the chain is not yet
    /// initialized / not mainnet.
    pub fn verify_stored_genesis(&self) -> Result<(), NodeError> {
        if self.network != NetworkMode::Mainnet {
            return Ok(());
        }
        let Some(_tip) = self.storage.tip()? else {
            return Ok(()); // Not yet initialized; bootstrap will create Block 0.
        };
        // Always verify Block 0, regardless of tip height — production chains (tip > 0)
        // must also refuse to start if genesis has been tampered with.
        let block0 = self
            .storage
            .get_block_by_height(0)?
            .ok_or_else(|| NodeError::InvalidGenesisManifest(
                "existing data dir has no Block 0; refusing to start".to_string(),
            ))?;
        if block0.hash() != MAINNET_GENESIS_HASH {
            return Err(NodeError::InvalidGenesisManifest(format!(
                "existing data dir Block 0 hash {} does not equal embedded MAINNET_GENESIS_HASH {}; refusing to start",
                hex::encode(block0.hash()),
                hex::encode(MAINNET_GENESIS_HASH)
            )));
        }
        Ok(())
    }

    pub fn get_chain_info(&self) -> Result<ChainInfoResponse, NodeError> {
        let tip = self.storage.tip()?;
        let total_minted_units = self.storage.total_minted_units()?;
        let chain_id = self
            .storage
            .chain_id()?
            .or_else(|| *self.chain_id.lock().unwrap_or_else(|e| e.into_inner()));
        let mempool_size = self
            .mempool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .txs
            .len();
        let finalized_height = self.storage.finalized_height()?;

        Ok(ChainInfoResponse {
            network: self.network.as_str().to_string(),
            chain_id: hex::encode(chain_id.unwrap_or([0u8; 32])),
            tip_height: tip.as_ref().map(|t| t.height),
            tip_hash: tip.as_ref().map(|t| hex::encode(t.hash)),
            total_minted_units,
            max_supply_units: MAX_SUPPLY_UNITS,
            mempool_size,
            finality_active: finalized_height.is_some(),
            finalized_height,
        })
    }

    /// Read-only network health: block rate, hashrate trend, majority miner and finality
    /// refusals, plus the alert codes that are tripped right now. Cheap: hashrate comes
    /// from cumulative work (two binary searches), miner share from the cached miner stats.
    pub fn get_network_health(&self) -> Result<NetworkHealthResponse, NodeError> {
        let storage = &self.storage;
        let tip = storage.tip()?.ok_or(NodeError::ChainNotInitialized)?;
        let tip_block = storage
            .get_block_by_height(tip.height)?
            .ok_or(NodeError::ChainNotInitialized)?;
        let now = storage.now();
        let tip_timestamp = tip_block.header.timestamp;
        let secs_since_last_block = now.saturating_sub(tip_timestamp);

        let hour_start = self.height_at_or_before(tip.height, now.saturating_sub(3_600))?;
        let blocks_last_hour = match hour_start {
            Some(h) => tip.height - h,
            None => tip.height,
        };
        let hashrate_1h_hps = self.hashrate_since(&tip, tip_timestamp, now, 3_600)?;
        let hashrate_24h_hps = self.hashrate_since(&tip, tip_timestamp, now, 86_400)?;
        let hashrate_ratio = match (hashrate_1h_hps, hashrate_24h_hps) {
            (Some(a), Some(b)) if b > 0.0 => Some(a / b),
            _ => None,
        };

        let miners = self.get_miner_stats(ALERT_MINER_WINDOW)?;
        let top = miners
            .miners
            .iter()
            .max_by(|a, b| a.blocks.cmp(&b.blocks))
            .cloned();

        let finalized_height = storage.finalized_height()?;
        let deep_fork_refused = storage.deep_fork_refused()?;

        let mut alerts = Vec::new();
        if secs_since_last_block >= ALERT_NO_BLOCK_SECS {
            alerts.push("no_block_10m".to_string());
        }
        if hashrate_ratio.is_some_and(|r| r < ALERT_HASHRATE_RATIO) {
            alerts.push("hashrate_drop".to_string());
        }
        if top.as_ref().is_some_and(|m| m.share > ALERT_MINER_SHARE) {
            alerts.push("majority_miner".to_string());
        }
        if deep_fork_refused
            .as_ref()
            .is_some_and(|r| now.saturating_sub(r.seen_at) < ALERT_DEEP_FORK_SECS)
        {
            alerts.push("deep_fork_refused".to_string());
        }

        Ok(NetworkHealthResponse {
            tip_height: tip.height,
            tip_hash: hex::encode(tip.hash),
            tip_timestamp,
            now,
            secs_since_last_block,
            blocks_last_hour,
            hashrate_1h_hps,
            hashrate_24h_hps,
            hashrate_ratio,
            top_miner_address: top.as_ref().map(|m| m.address.clone()),
            top_miner_share: top.as_ref().map(|m| m.share),
            miner_window_blocks: miners.window_blocks,
            finality_active: finalized_height.is_some(),
            finalized_height,
            max_reorg_depth: crate::MAX_REORG_DEPTH,
            deep_fork_refused,
            alerts,
        })
    }

    /// Highest active-chain height `<= max_height` whose block timestamp is `<= ts`
    /// (binary search; timestamps are near-monotonic thanks to the MTP rule).
    fn height_at_or_before(&self, max_height: u64, ts: u64) -> Result<Option<u64>, NodeError> {
        let ts_at = |h: u64| -> Result<u64, NodeError> {
            Ok(self
                .storage
                .get_block_by_height(h)?
                .map(|b| b.header.timestamp)
                .unwrap_or(0))
        };
        if ts_at(0)? > ts {
            return Ok(None);
        }
        let (mut lo, mut hi) = (0u64, max_height);
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            if ts_at(mid)? <= ts {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        Ok(Some(lo))
    }

    /// Hashrate (H/s) over the last `window` seconds: cumulative-work difference between
    /// the tip and the last block before the window (Block 0 if the chain is younger),
    /// divided by the elapsed time up to `now`. `None` when work is unknown.
    fn hashrate_since(
        &self,
        tip: &crate::storage::ChainTip,
        tip_timestamp: u64,
        now: u64,
        window: u64,
    ) -> Result<Option<f64>, NodeError> {
        if tip.height == 0 {
            return Ok(None);
        }
        // Chain younger than the window: measure from Block 0.
        let start_h = self
            .height_at_or_before(tip.height, now.saturating_sub(window))?
            .unwrap_or(0);
        if start_h >= tip.height {
            return Ok(Some(0.0)); // no block in the whole window
        }
        let Some(start) = self.storage.get_block_by_height(start_h)? else {
            return Ok(None);
        };
        let (Some(w_tip), Some(w_start)) = (
            self.storage.get_block_work(&tip.hash)?,
            self.storage.get_block_work(&start.hash())?,
        ) else {
            return Ok(None);
        };
        let elapsed = now.max(tip_timestamp).saturating_sub(start.header.timestamp);
        if elapsed == 0 {
            return Ok(None);
        }
        Ok(Some(w_tip.saturating_sub(w_start) as f64 / elapsed as f64))
    }

    /// Read-only network/supply/vesting/halving/difficulty stats in one cheap call.
    ///
    /// The result is cached keyed by the tip hash and recomputed only when the tip
    /// changes. At most ~103 blocks are read per recompute (genesis, the tip block,
    /// up to 100 blocks for immature coinbase, and one older block for hashrate),
    /// well within the 121-block budget.
    pub fn get_supply_stats(&self) -> Result<SupplyStatsResponse, NodeError> {
        let tip = self
            .storage
            .tip()?
            .ok_or(NodeError::ChainNotInitialized)?;
        let tip_hash = tip.hash;

        // Return the cached value when the tip has not changed.
        {
            let cache = self
                .supply_stats_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((cached_hash, cached)) = cache.as_ref() {
                if *cached_hash == tip_hash {
                    return Ok(cached.clone());
                }
            }
        }

        let total_minted_units = self.storage.total_minted_units()?;
        let tip_block = self
            .storage
            .get_block_by_height(tip.height)?
            .ok_or_else(|| NodeError::Storage(StorageError::BlockNotFound(tip_hash)))?;
        let tip_timestamp = tip_block.header.timestamp;

        // Block 0 (genesis): premine and founder vesting.
        let genesis = self
            .storage
            .get_block_by_height(0)?
            .ok_or_else(|| NodeError::Storage(StorageError::BlockNotFound(tip.hash)))?;
        let genesis_tx = genesis
            .transactions
            .first()
            .ok_or_else(|| NodeError::Storage(StorageError::EmptyBlock))?;
        let premine_units: u64 = genesis_tx
            .outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value))
            .ok_or(ConsensusError::Overflow)?;
        let founder_locked_units: u64 = genesis_tx
            .outputs
            .iter()
            .filter(|o| o.unlock_height > tip.height)
            .try_fold(0u64, |acc, o| acc.checked_add(o.value))
            .ok_or(ConsensusError::Overflow)?;

        let mined_pow_units = total_minted_units.saturating_sub(premine_units);
        let remaining_units = MAX_SUPPLY_UNITS.saturating_sub(total_minted_units);

        // Immature coinbase: coinbase outputs of blocks in
        // (tip.height - COINBASE_MATURITY, tip.height], excluding Block 0. A
        // coinbase from block h is locked at tip T iff h > T - COINBASE_MATURITY,
        // matching storage's stored unlock_height = max(declared, created_height + 100).
        let immature_start = tip.height.saturating_sub(COINBASE_MATURITY).saturating_add(1);
        let mut immature_coinbase_units: u64 = 0;
        for h in immature_start..=tip.height {
            if h == 0 {
                continue;
            }
            let block = self
                .storage
                .get_block_by_height(h)?
                .ok_or_else(|| NodeError::Storage(StorageError::BlockNotFound(tip_hash)))?;
            if let Some(coinbase) = block.transactions.first() {
                immature_coinbase_units = immature_coinbase_units
                    .checked_add(
                        coinbase
                            .outputs
                            .iter()
                            .try_fold(0u64, |acc, o| acc.checked_add(o.value))
                            .ok_or(ConsensusError::Overflow)?,
                    )
                    .ok_or(ConsensusError::Overflow)?;
            }
        }

        let circulating_units = total_minted_units
            .saturating_sub(founder_locked_units)
            .saturating_sub(immature_coinbase_units);

        // Halving schedule for the *next* block (tip.height + 1).
        let current_subsidy_units = block_subsidy(tip.height + 1);
        let halvings_done = (tip.height + 1) / HALVING_INTERVAL_BLOCKS;
        let next_halving_height = (halvings_done + 1) * HALVING_INTERVAL_BLOCKS;
        let blocks_to_next_halving = next_halving_height.saturating_sub(tip.height + 1);

        // Next founder unlock within the 12-month vesting window.
        let mut next_founder_unlock_height: Option<u64> = None;
        let mut next_founder_unlock_units: u64 = 0;
        for month in 1..=VESTING_MONTHS {
            let unlock_h = month * BLOCKS_PER_MONTH;
            if unlock_h > tip.height {
                next_founder_unlock_height = Some(unlock_h);
                next_founder_unlock_units =
                    FOUNDER_MONTHLY_TRANCHE_UNITS * FOUNDER_WALLET_COUNT as u64;
                break;
            }
        }

        // Difficulty (POW_LIMIT / target) and hashrate (2^256 / (target + 1) / avg time).
        let current_target = hex::encode(tip_block.header.target);
        let difficulty = difficulty_from_target(&tip_block.header.target);

        // Average block time over the last `n = min(120, tip.height)` blocks.
        let stats_window_blocks = tip.height.min(120);
        let (avg_block_time_secs, est_hashrate_hps) = if stats_window_blocks == 0 {
            (None, None)
        } else {
            let older = tip.height - stats_window_blocks;
            let older_block = self
                .storage
                .get_block_by_height(older)?
                .ok_or_else(|| NodeError::Storage(StorageError::BlockNotFound(tip_hash)))?;
            let elapsed = tip_timestamp.saturating_sub(older_block.header.timestamp) as f64;
            let avg = elapsed / stats_window_blocks as f64;
            let hashrate = if avg > 0.0 {
                let mut target_plus_one = tip_block.header.target;
                for b in target_plus_one.iter_mut().rev() {
                    *b = b.wrapping_add(1);
                    if *b != 0 {
                        break;
                    }
                }
                let expected_hashes = 2.0f64.powi(256) / target_to_f64(&target_plus_one);
                Some(expected_hashes / avg)
            } else {
                None
            };
            (Some(avg), hashrate)
        };

        let response = SupplyStatsResponse {
            network: self.network.as_str().to_string(),
            tip_height: tip.height,
            tip_hash: hex::encode(tip_hash),
            tip_timestamp,
            max_supply_units: MAX_SUPPLY_UNITS,
            total_minted_units,
            premine_units,
            mined_pow_units,
            remaining_units,
            founder_locked_units,
            immature_coinbase_units,
            circulating_units,
            current_subsidy_units,
            halving_interval_blocks: HALVING_INTERVAL_BLOCKS,
            halvings_done,
            next_halving_height,
            blocks_to_next_halving,
            next_founder_unlock_height,
            next_founder_unlock_units,
            current_target,
            difficulty,
            avg_block_time_secs,
            est_hashrate_hps,
            stats_window_blocks,
        };

        // Cache by tip hash.
        {
            let mut cache = self
                .supply_stats_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cache = Some((tip_hash, response.clone()));
        }
        Ok(response)
    }

    /// Read-only miner-share stats for the last `blocks` blocks of the active chain
    /// (excluding Block 0), grouped by coinbase output[0] address.
    ///
    /// `blocks` is clamped to `1..=2000`. The result is cached by `(tip hash, N)` and
    /// recomputed only when the tip or the window size changes.
    pub fn get_miner_stats(&self, blocks: u64) -> Result<MinerStatsResponse, NodeError> {
        let tip = self
            .storage
            .tip()?
            .ok_or(NodeError::ChainNotInitialized)?;
        let tip_hash = tip.hash;
        let n = blocks.clamp(1, 2000);

        // Return the cached value when (tip hash, N) has not changed.
        {
            let cache = self
                .miner_stats_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((cached_key, cached)) = cache.as_ref() {
                if *cached_key == (tip_hash, n) {
                    return Ok(cached.clone());
                }
            }
        }

        let tip_height = tip.height;
        // Window: the last `n` blocks of the active chain, excluding Block 0.
        let start = tip_height
            .saturating_sub(n)
            .saturating_add(1)
            .max(1);
        let window_blocks = if start <= tip_height {
            tip_height - start + 1
        } else {
            0
        };

        // Count blocks per coinbase output[0] address.
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        for h in start..=tip_height {
            let block = self
                .storage
                .get_block_by_height(h)?
                .ok_or_else(|| NodeError::Storage(StorageError::BlockNotFound(tip_hash)))?;
            if let Some(coinbase) = block.transactions.first() {
                if let Some(output) = coinbase.outputs.first() {
                    *counts.entry(output.address.clone()).or_insert(0) += 1;
                }
            }
        }

        // Sort by blocks desc, then address asc for determinism.
        let mut entries: Vec<(String, u64)> = counts.into_iter().collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        let window = window_blocks as f64;
        let mut miners: Vec<MinerEntry> = Vec::new();
        let mut others_blocks: u64 = 0;
        let mut others_count: usize = 0;
        for (i, (address, block_count)) in entries.into_iter().enumerate() {
            if i < 50 {
                miners.push(MinerEntry {
                    address,
                    blocks: block_count,
                    share: if window > 0.0 {
                        block_count as f64 / window
                    } else {
                        0.0
                    },
                });
            } else {
                others_blocks += block_count;
                others_count += 1;
            }
        }
        if others_count > 0 {
            miners.push(MinerEntry {
                address: "others".to_string(),
                blocks: others_blocks,
                share: if window > 0.0 {
                    others_blocks as f64 / window
                } else {
                    0.0
                },
            });
        }

        let response = MinerStatsResponse {
            tip_height,
            window_blocks,
            miners,
        };

        // Cache by (tip hash, N).
        {
            let mut cache = self
                .miner_stats_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cache = Some(((tip_hash, n), response.clone()));
        }
        Ok(response)
    }

    pub fn get_block_by_height(&self, height: u64) -> Result<Option<BlockView>, NodeError> {
        Ok(self
            .storage
            .get_block_by_height(height)?
            .as_ref()
            .map(BlockView::from_block))
    }

    pub fn get_block_by_hash(&self, hash_hex: &str) -> Result<Option<BlockView>, NodeError> {
        let hash = decode_hash32("hash", hash_hex)?;
        Ok(self
            .storage
            .get_block_by_hash(&hash)?
            .as_ref()
            .map(BlockView::from_block))
    }

    pub fn get_balance(&self, address: &str) -> Result<BalanceResponse, NodeError> {
        if !is_valid_address(address) {
            return Err(NodeError::InvalidAddress);
        }
        let bal = self.storage.get_balance(address)?;
        Ok(BalanceResponse {
            address: address.to_string(),
            spendable: bal.spendable,
            locked: bal.locked,
            total: bal.total,
            current_height: bal.current_height,
        })
    }

    pub fn get_utxos(&self, address: &str) -> Result<Vec<UtxoView>, NodeError> {
        if !is_valid_address(address) {
            return Err(NodeError::InvalidAddress);
        }
        let tip_height = self.storage.tip_height()?;
        let mut utxos = self.storage.get_utxos_for_address(address)?;
        utxos.sort_by(|a, b| {
            a.1.unlock_height
                .cmp(&b.1.unlock_height)
                .then_with(|| a.0.cmp(&b.0))
        });

        Ok(utxos
            .into_iter()
            .map(|(outpoint, output)| {
                let spendable = tip_height.is_some_and(|h| h >= output.unlock_height);
                UtxoView {
                    txid: hex::encode(outpoint.txid),
                    vout: outpoint.vout,
                    value: output.value,
                    address: output.address,
                    unlock_height: output.unlock_height,
                    spendable,
                }
            })
            .collect())
    }

    pub fn get_vesting_schedule(&self, address: &str) -> Result<VestingScheduleResponse, NodeError> {
        if !is_valid_address(address) {
            return Err(NodeError::InvalidAddress);
        }
        let bal = self.storage.get_balance(address)?;
        let tranches = self.get_utxos(address)?;
        Ok(VestingScheduleResponse {
            address: address.to_string(),
            current_height: bal.current_height,
            spendable: bal.spendable,
            locked: bal.locked,
            total: bal.total,
            tranches,
        })
    }

    pub fn validate_pqc_address(&self, address: &str) -> ValidateAddressResponse {
        ValidateAddressResponse {
            address: address.to_string(),
            valid: is_valid_address(address),
            prefix: crate::ADDRESS_PREFIX.to_string(),
        }
    }

    /// Validate a signed transaction against persistent UTXOs + mempool and admit it to the mempool.
    /// Number of transactions currently in the mempool (used by tests and P2P reconciliation).
    pub fn mempool_tx_count(&self) -> usize {
        self.mempool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .txs
            .len()
    }

    /// Validate a signed transaction against persistent UTXOs + mempool and admit it to the mempool.
    ///
    /// If a P2P relay channel is wired ([`Self::with_relay_tx`]), the accepted
    /// transaction is also sent on it for gossip to peers (non-blocking; a slow
    /// relay never blocks submission).
    pub fn submit_tx(&self, tx: Transaction) -> Result<SubmitTxResponse, NodeError> {
        let resp = self.submit_tx_inner(tx.clone())?;
        // Relay to P2P peers (non-blocking; unbounded mpsc channel means send never
        // blocks while the relay receiver is alive; a dead receiver just drops txs).
        if let Some(ref ch) = self.relay_tx {
            let _ = ch.send(tx);
        }
        Ok(resp)
    }

    /// Validate and admit a transaction without relaying on the P2P channel.
    /// Used by the P2P inbound path, which handles its own except-sender gossip.
    pub(crate) fn accept_tx(&self, tx: Transaction) -> Result<SubmitTxResponse, NodeError> {
        self.submit_tx_inner(tx)
    }

    fn submit_tx_inner(&self, tx: Transaction) -> Result<SubmitTxResponse, NodeError> {
        if tx.inputs.is_empty() || tx.outputs.is_empty() {
            return Err(ConsensusError::EmptyTransaction.into());
        }

        // Chain-bound replay protection: reject transactions signed for a different chain.
        let expected_chain_id = self
            .storage
            .chain_id()?
            .or_else(|| *self.chain_id.lock().unwrap_or_else(|e| e.into_inner()))
            .ok_or(NodeError::ChainNotInitialized)?;
        if tx.chain_id != expected_chain_id {
            return Err(
                ConsensusError::TransactionChainIdMismatch {
                    expected: expected_chain_id,
                    got: tx.chain_id,
                }
                .into(),
            );
        }

        let mut output_sum: u64 = 0;
        for out in &tx.outputs {
            if !is_valid_address(&out.address) {
                return Err(ConsensusError::InvalidAddress.into());
            }
            output_sum = output_sum
                .checked_add(out.value)
                .ok_or(ConsensusError::Overflow)?;
        }

        let Some(current_height) = self.storage.tip_height()? else {
            return Err(NodeError::ChainNotInitialized);
        };

        let txid = tx.txid();

        let tx_size = tx.serialized_size();
        if tx_size > crate::MAX_TX_BYTES {
            return Err(ConsensusError::TransactionTooLarge {
                got: tx_size,
                max: crate::MAX_TX_BYTES,
            }
            .into());
        }

        let mut mempool = self.mempool.lock().unwrap_or_else(|e| e.into_inner());
        if mempool.txids.contains(&txid) {
            return Err(NodeError::DuplicateTransaction);
        }
        if mempool.txs.len() >= self.max_mempool_txs {
            return Err(NodeError::MempoolFull {
                max: self.max_mempool_txs,
            });
        }
        if mempool
            .total_bytes
            .saturating_add(tx_size)
            .gt(&self.max_mempool_bytes)
        {
            return Err(NodeError::MempoolByteLimitExceeded {
                got: mempool.total_bytes.saturating_add(tx_size),
                max: self.max_mempool_bytes,
            });
        }

        // Pre-filter structural bounds, mempool conflicts, UTXO existence, unlock_height, and address
        let mut seen_inputs = HashSet::with_capacity(tx.inputs.len());
        let mut resolved_utxos: Vec<TxOutput> = Vec::with_capacity(tx.inputs.len());
        let mut input_sum: u64 = 0;

        for input in &tx.inputs {
            if !seen_inputs.insert(input.prev_out.clone()) {
                return Err(ConsensusError::DuplicateInput.into());
            }
            if mempool.spent_outpoints.contains(&input.prev_out) {
                return Err(NodeError::MempoolConflict(input.prev_out.clone()));
            }
            let utxo = self
                .storage
                .get_utxo(&input.prev_out)?
                .ok_or_else(|| NodeError::MissingUtxo(input.prev_out.clone()))?;

            if current_height < utxo.unlock_height {
                return Err(ConsensusError::UtxoLocked {
                    unlock_height: utxo.unlock_height,
                    current_height,
                }
                .into());
            }
            if derive_address(&input.public_key) != utxo.address {
                return Err(ConsensusError::AddressMismatch.into());
            }

            input_sum = input_sum
                .checked_add(utxo.value)
                .ok_or(ConsensusError::Overflow)?;
            resolved_utxos.push(utxo);
        }

        if output_sum > input_sum {
            return Err(ConsensusError::InsufficientInputs.into());
        }

        // Minimum relay fee policy: fee must be at least 1 base unit per serialized byte.
        // Checked here (before expensive signature verification) so cheap-fail first.
        // Policy only: `apply_block_at` still accepts zero-fee transactions in blocks.
        let fee = input_sum.saturating_sub(output_sum);
        let min_fee = (tx_size as u64).saturating_mul(crate::MIN_RELAY_FEE_PER_BYTE);
        if fee < min_fee {
            return Err(NodeError::FeeBelowMinimum {
                fee,
                min_fee,
                tx_size,
            });
        }

        // Expensive ML-DSA-65 signature verification after all cheap checks pass
        let digest = tx.signing_digest();
        for (input, utxo) in tx.inputs.iter().zip(resolved_utxos.iter()) {
            validate_spend(utxo, input, &digest, current_height)?;
        }

        for input in &tx.inputs {
            mempool.spent_outpoints.insert(input.prev_out.clone());
        }
        mempool.txids.insert(txid);
        mempool.total_bytes += tx_size;
        mempool.txs.push(tx);

        Ok(SubmitTxResponse {
            txid: hex::encode(txid),
            accepted: true,
            mempool_size: mempool.txs.len(),
        })
    }

    /// Mine and apply one block on top of the current tip (solo block production).
    ///
    /// Builds a template from the mempool, sets the consensus-required difficulty target for the
    /// chosen timestamp, grinds the SHA3-256 proof-of-work nonce, and applies the block through the
    /// full `apply_block` validation path. The mempool lock is *not* held while grinding. Returns
    /// `Ok(None)` if `stop` was raised before a block was found.
    pub fn mine_next_block(
        &self,
        coinbase_address: &str,
        stop: &AtomicBool,
    ) -> Result<Option<BlockView>, NodeError> {
        self.mine_next_block_with(coinbase_address, stop, 1, &AtomicU64::new(0))
    }

    /// [`Self::mine_next_block`] on `threads` CPU threads. `hashes` is increased by the number
    /// of hashes tried, so the caller can report a hashrate.
    pub fn mine_next_block_with(
        &self,
        coinbase_address: &str,
        stop: &AtomicBool,
        threads: usize,
        hashes: &AtomicU64,
    ) -> Result<Option<BlockView>, NodeError> {
        if !is_valid_address(coinbase_address) {
            return Err(NodeError::InvalidAddress);
        }

        loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let Some(req) = self.storage.next_block_requirements()? else {
                return Err(NodeError::ChainNotInitialized);
            };

            let chain_id = self
                .storage
                .chain_id()?
                .or_else(|| *self.chain_id.lock().unwrap_or_else(|e| e.into_inner()))
                .ok_or(NodeError::ChainNotInitialized)?;

            // Mempool snapshot in FIFO order.
            let pending: Vec<Transaction> = {
                let mempool = self.mempool.lock().unwrap_or_else(|e| e.into_inner());
                mempool.txs.clone()
            };

            // Select transactions in mempool order (FIFO), stopping before any transaction
            // would push the block over the configured block limits. `max_block_txs` includes
            // the coinbase, so at most `max_block_txs - 1` user transactions are selected.
            let timestamp = current_unix_timestamp().max(req.min_timestamp);
            let target = req.target_for(timestamp);
            let placeholder_coinbase = Transaction {
                version: 1,
                chain_id,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value: block_subsidy(req.height),
                    address: coinbase_address.to_string(),
                    unlock_height: 0,
                }],
            };

            // Incremental (O(n)) template sizing: serialize the header plus the placeholder
            // coinbase once into `base_len`, then charge each candidate transaction only its
            // own serialized length plus one separator byte (the comma between array
            // elements). This avoids rebuilding and re-serializing the whole block -- and
            // recomputing its merkle root -- for every mempool transaction.
            //
            // `base_len` is measured with the placeholder coinbase (`block_subsidy` only, no
            // fees). The real coinbase carved after selection is `subsidy + selected_fees`,
            // so its JSON value field can be a few digits longer than the placeholder's. That
            // difference -- plus the nonce growing from `0` while grinding -- is bounded by
            // `BLOCK_TEMPLATE_SIZE_MARGIN`, so the estimate never under-counts the real
            // serialized template by more than the margin and the final template still fits
            // within `max_block_bytes`.
            let base_block = Block::new(
                1,
                req.height,
                req.prev_hash,
                timestamp,
                target,
                0,
                vec![placeholder_coinbase.clone()],
            );
            let base_len: usize = serde_json::to_vec(&base_block)?.len();
            let mut estimate = base_len;

            let mut selected: Vec<Transaction> =
                Vec::with_capacity(self.max_block_txs.saturating_sub(1));
            let mut selected_fees: u64 = 0;
            for tx in &pending {
                // Coinbase + already-selected transactions + this candidate transaction.
                if selected.len() + 2 > self.max_block_txs {
                    break;
                }
                let tx_json = serde_json::to_vec(tx)?;
                // One separator byte (the comma between array elements) per added transaction.
                let tx_len = tx_json.len() + 1;
                if estimate
                    .checked_add(tx_len)
                    .ok_or(ConsensusError::Overflow)?
                    > self.max_block_bytes.saturating_sub(BLOCK_TEMPLATE_SIZE_MARGIN)
                {
                    break;
                }
                estimate += tx_len;
                selected_fees = selected_fees
                    .checked_add(self.tx_fee(tx)?)
                    .ok_or(ConsensusError::Overflow)?;
                selected.push(tx.clone());
            }

            let coinbase_value = block_subsidy(req.height)
                .checked_add(selected_fees)
                .ok_or(ConsensusError::Overflow)?;
            let coinbase = Transaction {
                version: 1,
                chain_id,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value: coinbase_value,
                    address: coinbase_address.to_string(),
                    unlock_height: 0,
                }],
            };
            let mut txs = Vec::with_capacity(1 + selected.len());
            // Capture which transactions are included before `selected` is moved into `txs`.
            let included: HashSet<[u8; 32]> = selected.iter().map(|t| t.txid()).collect();
            txs.push(coinbase);
            txs.extend(selected.clone());

            let mut block = Block::new(1, req.height, req.prev_hash, timestamp, target, 0, txs);

            // Grind in chunks; rebuild the template every few seconds (fresh timestamp/target and
            // mempool) or as soon as the tip moves.
            let started = current_unix_timestamp();
            let stale = || -> Result<bool, NodeError> {
                if stop.load(Ordering::Relaxed) {
                    return Ok(true);
                }
                let tip_moved = self
                    .storage
                    .tip()?
                    .map(|t| t.hash != req.prev_hash)
                    .unwrap_or(true);
                Ok(tip_moved
                    || current_unix_timestamp().saturating_sub(started) >= MINING_TEMPLATE_REFRESH_SECS)
            };
            let Some(nonce) =
                grind_parallel(&block.header, threads, MINING_CHUNK_ITERS, hashes, stale)?
            else {
                continue;
            };
            block.header.nonce = nonce;

            // Final size check on the block exactly as `apply_block_at` measures it.
            let serialized = serde_json::to_vec(&block)?;

            // Debug-only invariant: the incremental estimate never under-counts the real
            // serialized template by more than `BLOCK_TEMPLATE_SIZE_MARGIN` (which covers
            // the real coinbase's extra digits vs the placeholder and the growing nonce).
            debug_assert!(
                serialized.len() <= estimate + BLOCK_TEMPLATE_SIZE_MARGIN,
                "estimate {estimate} + margin {} under-counted real size {}",
                BLOCK_TEMPLATE_SIZE_MARGIN,
                serialized.len()
            );

            if serialized.len() > crate::MAX_BLOCK_BYTES {
                return Err(ConsensusError::BlockTooLarge {
                    got: serialized.len(),
                    max: crate::MAX_BLOCK_BYTES,
                }
                .into());
            }

            self.storage.apply_block(&block)?;

            // Only the selected transactions leave the mempool; unselected transactions stay
            // for the next block.
            let mut mempool = self.mempool.lock().unwrap_or_else(|e| e.into_inner());
            for tx in selected.iter() {
                for input in &tx.inputs {
                    mempool.spent_outpoints.remove(&input.prev_out);
                }
            }
            let removed_bytes: usize = selected.iter().map(|t| t.serialized_size()).sum();
            mempool.total_bytes = mempool.total_bytes.saturating_sub(removed_bytes);
            mempool.txs.retain(|t| !included.contains(&t.txid()));
            for id in &included {
                mempool.txids.remove(id);
            }
            return Ok(Some(BlockView::from_block(&block)));
        }
    }

    /// Mine exactly one block (blocking until found). Convenience wrapper over `mine_next_block`.
    pub fn seal_pending_block(&self, coinbase_address: &str) -> Result<BlockView, NodeError> {
        let never_stop = AtomicBool::new(false);
        self.mine_next_block(coinbase_address, &never_stop)?
            .ok_or(NodeError::MiningInterrupted)
    }

    /// Accept a block received from a P2P peer: store it unvalidated (side-chain blocks may
    /// arrive before their parent), activate the best chain (reorg to heaviest if needed), and
    /// reconcile the in-memory mempool across the reorg. Returns the `ChainReorg` if one
    /// occurred, otherwise `Ok(None)`.
    pub fn accept_p2p_block(
        &self,
        block: &Block,
    ) -> Result<crate::storage::BlockAcceptance, NodeError> {
        // Mainnet guard: Block 0 from a peer must equal MAINNET_GENESIS_HASH, even
        // with the embedded genesis present. Prevents chain-split or bogus genesis.
        if self.network == NetworkMode::Mainnet && block.header.height == 0
            && block.hash() != MAINNET_GENESIS_HASH
        {
            return Err(NodeError::InvalidGenesisManifest(format!(
                "received Block 0 hash {} does not equal embedded MAINNET_GENESIS_HASH {}; rejecting",
                hex::encode(block.hash()),
                hex::encode(MAINNET_GENESIS_HASH)
            )));
        }
        // Store + fork choice run as one step under the storage chain lock, so a
        // second peer thread (or the miner) cannot interleave with this one.
        let acceptance = self.storage().accept_block(block)?;
        let reorg = match &acceptance {
            crate::storage::BlockAcceptance::AlreadyKnown { reorg }
            | crate::storage::BlockAcceptance::Stored { reorg } => reorg,
        };
        if let Some(reorg) = reorg {
            self.reconcile_mempool_after_reorg(reorg)?;
        }
        Ok(acceptance)
    }

    /// Reconcile the in-memory mempool across a reorg:
    ///  - Evict non-coinbase transactions included in newly applied blocks.
    ///  - Re-admit non-coinbase transactions from rolled-back blocks (re-validated vs new tip).
    fn reconcile_mempool_after_reorg(&self, reorg: &ChainReorg) -> Result<(), NodeError> {
        // Collect txids to evict (non-coinbase txs in applied blocks).
        let mut evict_txids: HashSet<[u8; 32]> = HashSet::new();
        for hash in &reorg.applied_blocks {
            let block = self
                .storage()
                .get_block_by_hash_direct(hash)?
                .ok_or_else(|| {
                    NodeError::Storage(StorageError::BlockNotFound(*hash))
                })?;
            for tx in block.transactions.iter().skip(1) {
                evict_txids.insert(tx.txid());
            }
        }

        // Collect candidate txs to re-admit (non-coinbase txs in undone blocks), in order.
        let mut re_admit: Vec<Transaction> = Vec::new();
        for hash in &reorg.undone_blocks {
            let block = self
                .storage()
                .get_block_by_hash_direct(hash)?
                .ok_or_else(|| {
                    NodeError::Storage(StorageError::BlockNotFound(*hash))
                })?;
            for tx in block.transactions.iter().skip(1) {
                if !evict_txids.contains(&tx.txid()) {
                    re_admit.push(tx.clone());
                }
            }
        }

        let expected_chain_id = self
            .storage()
            .chain_id()?
            .or_else(|| *self.chain_id.lock().unwrap_or_else(|e| e.into_inner()))
            .ok_or(NodeError::ChainNotInitialized)?;
        let current_height = self
            .storage()
            .tip_height()?
            .ok_or(NodeError::ChainNotInitialized)?;

        let mut mempool = self.mempool.lock().unwrap_or_else(|e| e.into_inner());

        // Evict applied-block transactions and rebuild spent_outpoints from the remainder.
        if !evict_txids.is_empty() {
            let removed_bytes: usize = mempool
                .txs
                .iter()
                .filter(|t| evict_txids.contains(&t.txid()))
                .map(|t| t.serialized_size())
                .sum();
            mempool.total_bytes = mempool.total_bytes.saturating_sub(removed_bytes);
            mempool.txs.retain(|t| !evict_txids.contains(&t.txid()));
            for id in &evict_txids {
                mempool.txids.remove(id);
            }
        }
        // Rebuild spent_outpoints from remaining mempool txs (collect first to avoid
        // borrowing mempool immutably and mutably at the same time).
        mempool.spent_outpoints.clear();
        let mut to_insert: Vec<crate::OutPoint> = Vec::new();
        for t in &mempool.txs {
            for inp in &t.inputs {
                to_insert.push(inp.prev_out.clone());
            }
        }
        for outpoint in to_insert {
            mempool.spent_outpoints.insert(outpoint);
        }

        // Re-admit rolled-back transactions against the new tip.
        for tx in re_admit {
            if mempool.txids.contains(&tx.txid()) {
                continue;
            }
            // Chain-bound replay protection: skip transactions signed for a different chain,
            // matching `ChainNode::submit_tx` validation against `chain_id`.
            if tx.chain_id != expected_chain_id {
                continue;
            }
            if mempool.txs.len() >= self.max_mempool_txs {
                break;
            }
            let tx_size = tx.serialized_size();
            if mempool.total_bytes.saturating_add(tx_size).gt(&self.max_mempool_bytes) {
                break;
            }

            // Structural + UTXO pre-validation (same cheap checks as submit_tx).
            // Compute the output sum once up front (not on every input iteration).
            let output_sum: u64 = tx
                .outputs
                .iter()
                .try_fold(0u64, |acc, o| acc.checked_add(o.value))
                .ok_or(ConsensusError::Overflow)?;
            let mut ok = true;
            let mut input_sum: u64 = 0;
            let mut seen_inputs = HashSet::with_capacity(tx.inputs.len());
            let mut resolved: Vec<(OutPoint, TxOutput)> = Vec::new();
            for input in &tx.inputs {
                if !seen_inputs.insert(input.prev_out.clone()) {
                    ok = false;
                    break;
                }
                if mempool.spent_outpoints.contains(&input.prev_out) {
                    ok = false;
                    break;
                }
                let utxo = match self.storage().get_utxo(&input.prev_out)? {
                    Some(u) => u,
                    None => { ok = false; break; }
                };
                if current_height < utxo.unlock_height {
                    ok = false;
                    break;
                }
                if derive_address(&input.public_key) != utxo.address {
                    ok = false;
                    break;
                }
                input_sum = input_sum.checked_add(utxo.value).ok_or(ConsensusError::Overflow)?;
                resolved.push((input.prev_out.clone(), utxo));
            }
            if !ok || output_sum > input_sum {
                continue;
            }

            // Expensive ML-DSA-65 signature verification after cheap checks pass.
            let digest = tx.signing_digest();
            let mut sig_ok = true;
            for (input, (_, utxo)) in tx.inputs.iter().zip(resolved.iter()) {
                if input.signature.len() != ml_dsa_65::SIG_LEN {
                    sig_ok = false;
                    break;
                }
                if validate_spend(utxo, input, &digest, current_height).is_err() {
                    sig_ok = false;
                    break;
                }
            }
            if !sig_ok {
                continue;
            }

            // Admit.
            for input in &tx.inputs {
                mempool.spent_outpoints.insert(input.prev_out.clone());
            }
            let txid = tx.txid();
            mempool.txids.insert(txid);
            mempool.total_bytes += tx_size;
            mempool.txs.push(tx);
        }
        drop(mempool);
        Ok(())
    }

    fn total_fees(&self, txs: &[Transaction]) -> Result<u64, NodeError> {
        let mut total_fees: u64 = 0;
        for tx in txs {
            let mut in_sum: u64 = 0;
            for inp in &tx.inputs {
                let utxo = self
                    .storage
                    .get_utxo(&inp.prev_out)?
                    .ok_or_else(|| NodeError::MissingUtxo(inp.prev_out.clone()))?;
                in_sum = in_sum
                    .checked_add(utxo.value)
                    .ok_or(ConsensusError::Overflow)?;
            }
            let out_sum: u64 = tx.outputs.iter().try_fold(0u64, |acc, o| {
                acc.checked_add(o.value).ok_or(ConsensusError::Overflow)
            })?;
            let fee = in_sum
                .checked_sub(out_sum)
                .ok_or(ConsensusError::InsufficientInputs)?;
            total_fees = total_fees
                .checked_add(fee)
                .ok_or(ConsensusError::Overflow)?;
        }
        Ok(total_fees)
    }

    /// Fee paid by a single non-coinbase transaction (input values minus output values,
    /// priced at persistent UTXO values). Mempool transactions are pre-validated, so their
    /// inputs exist in storage.
    fn tx_fee(&self, tx: &Transaction) -> Result<u64, NodeError> {
        self.total_fees(std::slice::from_ref(tx))
    }
}

fn decode_hash32(field: &'static str, hex_str: &str) -> Result<[u8; 32], NodeError> {
    let bytes = hex::decode(hex_str).map_err(|e| NodeError::InvalidHex {
        field,
        reason: e.to_string(),
    })?;
    bytes.try_into().map_err(|_| NodeError::InvalidHex {
        field,
        reason: "expected 32-byte (64-char) hex hash".to_string(),
    })
}

fn current_unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BLOCKS_PER_MONTH, COIN_UNIT, COINBASE_MATURITY, FOUNDER_MONTHLY_TRANCHE_UNITS,
        FOUNDER_WALLET_COUNT, GENESIS_CHAIN_ID, HALVING_INTERVAL_BLOCKS, MAX_BLOCK_BYTES,
        MAX_BLOCK_TXS, MAX_SUPPLY_UNITS, OutPoint, Transaction, TxInput, TxOutput,
    };
    use crate::block_subsidy;
    use fips204::traits::{Signer, SerDes};
    use std::env::temp_dir;
    use std::fs;

    struct TestDb {
        dir: std::path::PathBuf,
        path: std::path::PathBuf,
    }

    impl TestDb {
        fn new(prefix: &str) -> Self {
            let dir = temp_dir().join(format!("qtmc-node-test-{prefix}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create test dir");
            let path = dir.join("chain.redb");
            Self { dir, path }
        }
    }

    impl Drop for TestDb {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// Returns the chain_id derived from the node's genesis block.
    fn node_chain_id(node: &ChainNode) -> [u8; 32] {
        node.storage()
            .chain_id()
            .expect("chain_id readable")
            .expect("genesis applied")
    }

    /// Returns the outpoint of founder `i`'s immediately spendable genesis output.
    /// Each founder has 13 genesis outputs; the first (vout = i * 13) is unlocked at height 0.
    fn founder_genesis_outpoint(node: &ChainNode, founder_idx: usize) -> OutPoint {
        let block = node
            .storage()
            .get_block_by_height(0)
            .expect("read block 0")
            .expect("genesis exists");
        let genesis_tx = &block.transactions[0];
        let txid = genesis_tx.txid(); // height 0 => coinbase_txid == txid
        let vout = (founder_idx * 13) as u32;
        OutPoint { txid, vout }
    }

    /// Signs a transaction spending `prev_out` with the given founder key pair.
    fn sign_spend_tx(
        chain_id: [u8; 32],
        prev_out: OutPoint,
        pk: &ml_dsa_65::PublicKey,
        sk: &ml_dsa_65::PrivateKey,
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

    #[test]
    fn mempool_full_rejects_new_transactions() {
        let db = TestDb::new("mempool_full");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            3,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis succeeds");

        let chain_id = node_chain_id(&node);
        let keypairs = devnet_founder_keypairs();

        // Founders 0, 1, 2 each spend their unlocked genesis output -> mempool reaches 3 txs.
        for (i, (addr, pk, sk)) in keypairs.iter().enumerate().take(3) {
            let outpoint = founder_genesis_outpoint(&node, i);
            let tx = sign_spend_tx(chain_id, outpoint, pk, sk, addr, 1000);
            let resp = node
                .submit_tx(tx)
                .unwrap_or_else(|_| panic!("tx {i} accepted"));
            assert_eq!(resp.mempool_size, i + 1);
        }

        // The 4th transaction must be rejected because the mempool is full.
        let (addr, pk, sk) = &keypairs[3];
        let outpoint = founder_genesis_outpoint(&node, 3);
        let tx = sign_spend_tx(chain_id, outpoint, pk, sk, addr, 1000);
        let err = node.submit_tx(tx).unwrap_err();
        assert!(
            matches!(err, NodeError::MempoolFull { max } if max == 3),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn mempool_byte_limit_rejects_new_transactions() {
        let db = TestDb::new("mempool_bytes");
        // ~5,414 bytes per tx; two fit in 12,000 bytes, the third does not.
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            12_000,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis succeeds");

        let chain_id = node_chain_id(&node);
        let keypairs = devnet_founder_keypairs();

        // Two transactions fit within the byte limit.
        for (i, (addr, pk, sk)) in keypairs.iter().enumerate().take(2) {
            let outpoint = founder_genesis_outpoint(&node, i);
            let tx = sign_spend_tx(chain_id, outpoint, pk, sk, addr, 1000);
            node
                .submit_tx(tx)
                .unwrap_or_else(|_| panic!("tx {i} accepted"));
        }

        // The 3rd transaction would push total bytes over the 12,000-byte limit.
        let (addr, pk, sk) = &keypairs[2];
        let outpoint = founder_genesis_outpoint(&node, 2);
        let tx = sign_spend_tx(chain_id, outpoint, pk, sk, addr, 1000);
        let err = node.submit_tx(tx).unwrap_err();
        assert!(
            matches!(
                err,
                NodeError::MempoolByteLimitExceeded { got, max }
                    if max == 12_000 && got > 12_000
            ),
            "unexpected error: {err:?}"
        );
    }

    /// Mine a block at `height` on top of `prev_hash`, paying the coinbase to `coinbase_address`
    /// and including `txs`. Grinds a valid devnet PoW nonce. The block is built against the
    /// *current* tip's requirements, so all blocks in a reorg scenario must be mined before the
    /// tip moves (or the target recomputed for the target height).
    fn mine_block(
        storage: &ChainStorage,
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
        // Base the block timestamp on the genesis timestamp so it passes the MTP check
        // regardless of when genesis was bootstrapped (devnet uses wall-clock time).
        let genesis_ts = storage
            .get_block_by_height(0)
            .expect("read block 0")
            .expect("genesis exists")
            .header
            .timestamp;
        let timestamp = genesis_ts.saturating_add(30).saturating_add(height);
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
        let mut block = Block::new(
            1,
            height,
            prev_hash,
            timestamp,
            req.target_for(timestamp),
            0,
            all_txs,
        );
        assert!(
            crate::pow::grind_nonce(&mut block.header, 0, 10_000_000),
            "devnet PoW is trivial"
        );
        block
    }

    /// Sign a transaction spending multiple `prev_out`s with the corresponding founder keys.
    fn multi_input_spend_tx(
        chain_id: [u8; 32],
        inputs: &[(OutPoint, &ml_dsa_65::PublicKey, &ml_dsa_65::PrivateKey)],
        to: &str,
        value: u64,
    ) -> Transaction {
        let mut tx = Transaction {
            version: 1,
            chain_id,
            inputs: inputs
                .iter()
                .map(|(prev_out, pk, _)| TxInput {
                    prev_out: prev_out.clone(),
                    public_key: (*pk).clone().into_bytes().to_vec(),
                    signature: Vec::new(),
                })
                .collect(),
            outputs: vec![TxOutput {
                value,
                address: to.to_string(),
                unlock_height: 0,
            }],
        };
        let digest = tx.signing_digest();
        for (input, (_, _, sk)) in tx.inputs.iter_mut().zip(inputs.iter()) {
            let sig = sk.try_sign(&digest, &[]).expect("signing succeeds");
            input.signature = sig.to_vec();
        }
        tx
    }

    #[test]
    fn multi_input_tx_re_admitted_after_reorg() {
        let db = TestDb::new("reorg_multi_input");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis succeeds");

        let chain_id = node_chain_id(&node);
        let keypairs = devnet_founder_keypairs();
        let (addr0, pk0, sk0) = &keypairs[0];
        let (_addr1, pk1, sk1) = &keypairs[1];
        let (addr2, _pk2, _sk2) = &keypairs[2];

        let out0 = founder_genesis_outpoint(&node, 0); // vout 0, unlocked at height 0
        let out1 = founder_genesis_outpoint(&node, 1); // vout 13, unlocked at height 0
        let _out2 = founder_genesis_outpoint(&node, 2); // vout 26, unlocked at height 0

        // Multi-input tx T spending founder 0 + founder 1 genesis outputs (1 input signature each).
        // input_sum = 84_000 coins, output = 83_000 coins (1_000 coin fee).
        let tx_value = (42_000 * 2 - 1_000) * COIN_UNIT;
        let tx = multi_input_spend_tx(chain_id, &[(out0, pk0, sk0), (out1, pk1, sk1)], addr0, tx_value);

        // Submit T to the mempool.
        let resp = node.submit_tx(tx.clone()).expect("tx accepted");
        assert_eq!(resp.mempool_size, 1);

        let genesis_hash = node.storage().tip().unwrap().unwrap().hash;

        // Mine both height-1 blocks while the tip is still genesis, so they share the same
        // difficulty requirements. Block 1 (main chain) spends founder 2 (no conflict with T);
        // block 1' (side chain) contains T.
        let block1 = mine_block(node.storage(), 1, genesis_hash, addr2, chain_id, vec![]);
        let block1_hash = block1.hash();
        let block1p = mine_block(node.storage(), 1, genesis_hash, addr0, chain_id, vec![tx.clone()]);
        let block1p_hash = block1p.hash();

        // Store the side-chain block without applying it yet.
        node.storage()
            .store_unvalidated_block(&block1p)
            .expect("store side-chain block 1'");

        // Apply main chain block 1. T stays in the mempool (no conflict, different UTXOs).
        node.storage().apply_block(&block1).expect("apply block 1");
        assert_eq!(node.mempool_tx_count(), 1, "T stays in mempool after block 1");

        // Reorg to the side chain: block 1 undone, block 1' applied. T is in an applied block,
        // so it is evicted from the mempool.
        let reorg = node
            .storage()
            .reorganize_to(&block1p_hash)
            .expect("reorg to side chain")
            .expect("reorg occurred");
        assert_eq!(reorg.applied_blocks, vec![block1p_hash]);
        assert_eq!(reorg.undone_blocks, vec![block1_hash]);
        node.reconcile_mempool_after_reorg(&reorg).expect("reconcile side chain");
        assert_eq!(
            node.mempool_tx_count(),
            0,
            "T evicted (now confirmed in block 1')"
        );

        // Reorg back to the main chain: block 1' undone, block 1 applied. T is in an undone
        // block, so it is re-validated against the new tip (block 1) and re-admitted.
        let reorg_back = node
            .storage()
            .reorganize_to(&block1_hash)
            .expect("reorg back to main chain")
            .expect("reorg occurred");
        assert_eq!(reorg_back.undone_blocks, vec![block1p_hash]);
        assert_eq!(reorg_back.applied_blocks, vec![block1_hash]);
        node.reconcile_mempool_after_reorg(&reorg_back).expect("reconcile main chain");
        assert_eq!(
            node.mempool_tx_count(),
            1,
            "T re-admitted after reorg back to main chain"
        );

        let mempool = node.mempool.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(mempool.txs.len(), 1);
        assert_eq!(mempool.txs[0].txid(), tx.txid());
        assert_eq!(
            mempool.txs[0].inputs.len(),
            2,
            "multi-input tx preserved through reorg"
        );
    }

    #[test]
    fn chain_id_mismatch_tx_not_re_admitted_after_reorg() {
        let db = TestDb::new("reorg_chain_id");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis succeeds");

        let _chain_id = node_chain_id(&node);
        let wrong_chain_id = [9u8; 32]; // deliberately != the node's derived chain_id
        let keypairs = devnet_founder_keypairs();
        let (addr0, pk0, sk0) = &keypairs[0];

        let out0 = founder_genesis_outpoint(&node, 0);

        // A tx signed for a different chain. `submit_tx` would reject it, so we inject it
        // via a stored (unvalidated) block to exercise `reconcile_mempool_after_reorg`'s
        // chain_id guard directly.
        let wrong_tx = multi_input_spend_tx(wrong_chain_id, &[(out0, pk0, sk0)], addr0, 41_000 * COIN_UNIT);
        let _wrong_tx_hash = wrong_tx.txid();

        let genesis_hash = node.storage().tip().unwrap().unwrap().hash;
        let block_wrong = mine_block(node.storage(), 1, genesis_hash, addr0, wrong_chain_id, vec![wrong_tx.clone()]);
        let block_wrong_hash = block_wrong.hash();
        node.storage()
            .store_unvalidated_block(&block_wrong)
            .expect("store wrong-chain block");

        // Simulate a reorg where this block is undone: the tx must NOT be re-admitted because
        // its chain_id does not match the node's chain_id (matching submit_tx's guard).
        let tip = node.storage().tip().unwrap().unwrap();
        let reorg = ChainReorg {
            old_tip: Some(tip.clone()),
            new_tip: Some(tip),
            undone_blocks: vec![block_wrong_hash],
            applied_blocks: vec![],
        };
        node.reconcile_mempool_after_reorg(&reorg).expect("reconcile");

        // The wrong-chain-id tx must not have been re-admitted; mempool stays empty.
        assert_eq!(node.mempool_tx_count(), 0);
    }

    #[test]
    fn embedded_mainnet_genesis_hash_matches() {
        let block = build_mainnet_genesis_block().expect("embedded mainnet genesis builds");
        assert_eq!(block.hash(), MAINNET_GENESIS_HASH);
        let chain_id = chain_id_from_genesis_hash(&block.hash());
        assert_ne!(chain_id, GENESIS_CHAIN_ID, "chain_id derived from genesis hash, not zero");
        assert_eq!(block.header.height, 0);
        assert_eq!(block.header.prev_hash, [0u8; 32]);
    }

    #[test]
    fn verify_stored_genesis_matches_when_tip_above_zero() {
        // Mainnet node bootstraps from embedded genesis, mines a few blocks (tip > 0),
        // then verify_stored_genesis must still pass.
        let db = TestDb::new("verify_match_tip_gt_0");
        let node = ChainNode::open(&db.path, NetworkMode::Mainnet).expect("mainnet node opens");
        node.bootstrap_genesis(None).expect("embedded genesis bootstraps");
        let founder_addr = &devnet_founder_addresses()[0];
        // Mine a few blocks to get tip > 0 (devnet-style PoW on mainnet network is fine
        // because we only care about genesis verification, not consensus validity).
        let _ = node.mine_next_block(founder_addr, &std::sync::atomic::AtomicBool::new(false));
        let tip = node.storage().tip().expect("tip readable").expect("tip exists");
        assert!(tip.height > 0, "tip must be above 0");
        node.verify_stored_genesis().expect("verify passes with matching genesis at tip > 0");
    }

    #[test]
    fn verify_stored_genesis_refused_when_genesis_differs() {
        // Mainnet node with a different Block 0 stored (tip > 0) must be refused.
        let db = TestDb::new("verify_refused_tip_gt_0");
        let node = ChainNode::open(&db.path, NetworkMode::Mainnet).expect("mainnet node opens");
        // Store a genesis block with a DIFFERENT hash (devnet timestamp, mainnet target).
        let addrs = devnet_founder_addresses();
        let wrong_genesis = crate::build_genesis_block(
            &addrs,
            1_700_000_000, // different timestamp -> different hash
            crate::pow::MAINNET_GENESIS_TARGET,
        )
        .expect("wrong genesis block builds");
        assert_ne!(wrong_genesis.hash(), MAINNET_GENESIS_HASH);
        node.storage().apply_block(&wrong_genesis).expect("wrong genesis stored");
        // Mine a block on top to get tip > 0.
        let founder_addr = &devnet_founder_addresses()[0];
        let _ = node.mine_next_block(founder_addr, &std::sync::atomic::AtomicBool::new(false));
        let tip = node.storage().tip().expect("tip readable").expect("tip exists");
        assert!(tip.height > 0, "tip must be above 0");
        let err = node.verify_stored_genesis().unwrap_err();
        assert!(
            matches!(err, NodeError::InvalidGenesisManifest(_)),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn accept_p2p_block_rejects_wrong_block0_on_mainnet() {
        // A peer Block 0 with a hash != MAINNET_GENESIS_HASH must be rejected on mainnet.
        let db = TestDb::new("p2p_reject_wrong_block0");
        let node = ChainNode::open(&db.path, NetworkMode::Mainnet).expect("mainnet node opens");
        node.bootstrap_genesis(None).expect("embedded genesis bootstraps");

        // Build a peer Block 0 with a different hash.
        let addrs = devnet_founder_addresses();
        let wrong_block0 = crate::build_genesis_block(
            &addrs,
            1_700_000_000, // different timestamp -> different hash
            crate::pow::MAINNET_GENESIS_TARGET,
        )
        .expect("wrong peer block 0 builds");
        assert_ne!(wrong_block0.hash(), MAINNET_GENESIS_HASH);

        let err = node.accept_p2p_block(&wrong_block0).unwrap_err();
        assert!(
            matches!(err, NodeError::InvalidGenesisManifest(_)),
            "unexpected error: {err:?}"
        );
    }

    /// Mempool larger than one block: only `max_block_txs - 1` user transactions plus the
    /// coinbase fit in a block. Unselected transactions stay in the mempool and are mined in
    /// the next block. The coinbase equals the subsidy plus the fees of the included
    /// transactions only.
    #[test]
    fn mine_next_block_respects_max_block_tx_limit() {
        let db = TestDb::new("mine_block_tx_limit");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            5, // coinbase + 4 user transactions per block (max_block_txs includes the coinbase)
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis succeeds");

        let chain_id = node_chain_id(&node);
        let keypairs = devnet_founder_keypairs();
        let (addr0, _pk0, _sk0) = &keypairs[0];
        let (addr1, _pk1, _sk1) = &keypairs[1];

        // Founder genesis outputs pay 42,000 coins each; each transaction pays 999 units on,
        // so the fee per transaction is deterministic.
        let fee_per_tx = 42_000 * COIN_UNIT - 999;

        // Submit 8 transactions spending 8 distinct founders' unlocked genesis outputs:
        // more than one block can hold.
        for (i, keypair) in keypairs.iter().enumerate().take(8usize) {
            let outpoint = founder_genesis_outpoint(&node, i);
            let tx = sign_spend_tx(chain_id, outpoint, &keypair.1, &keypair.2, addr1, 999);
            node.submit_tx(tx).unwrap_or_else(|_| panic!("tx {i} accepted"));
        }
        assert_eq!(node.mempool_tx_count(), 8);

        // First block: coinbase + exactly 4 transactions.
        let view = node.seal_pending_block(addr0).expect("first block mined");
        assert_eq!(view.transactions.len(), 5, "coinbase + 4 transactions");
        assert_eq!(
            view.transactions[0].outputs[0].value,
            block_subsidy(1) + 4 * fee_per_tx,
            "coinbase = subsidy + included fees only"
        );
        assert_eq!(node.mempool_tx_count(), 4, "unselected transactions stay in the mempool");

        // The block passes the real consensus limits (unchecked by the test-only cap).
        let stored = node
            .storage()
            .get_block_by_height(1)
            .expect("read block 1")
            .expect("block 1 exists");
        assert!(stored.transactions.len() <= crate::MAX_BLOCK_TXS);
        assert!(
            serde_json::to_vec(&stored).expect("serialize block 1").len() <= crate::MAX_BLOCK_BYTES,
            "block 1 under MAX_BLOCK_BYTES"
        );

        // Leftovers are mined in the next block.
        let view2 = node.seal_pending_block(addr0).expect("second block mined");
        assert_eq!(view2.transactions.len(), 5);
        assert_eq!(
            view2.transactions[0].outputs[0].value,
            block_subsidy(2) + 4 * fee_per_tx,
            "coinbase = subsidy + included fees only"
        );
        assert_eq!(node.mempool_tx_count(), 0, "leftovers mined in the next block");
        let stored2 = node
            .storage()
            .get_block_by_height(2)
            .expect("read block 2")
            .expect("block 2 exists");
        assert!(
            serde_json::to_vec(&stored2).expect("serialize block 2").len() <= crate::MAX_BLOCK_BYTES,
            "block 2 under MAX_BLOCK_BYTES"
        );
        assert_eq!(node.storage().tip_height().expect("tip readable"), Some(2));
    }

    /// Mempool larger than one block by bytes: the template stops before a transaction would
    /// push `serde_json::to_vec(&block)` over `max_block_bytes`. Leftovers are mined next.
    #[test]
    fn multi_threaded_mining_builds_a_valid_chain_and_honours_stop() {
        let db = TestDb::new("multi_thread_mining");
        let node = ChainNode::open(&db.path, NetworkMode::Devnet).expect("node opens");
        node.bootstrap_genesis(None).expect("genesis");
        let addr = &devnet_founder_addresses()[0];
        let never = AtomicBool::new(false);
        let hashes = AtomicU64::new(0);
        for height in 1..=20u64 {
            // `apply_block` checks target, PoW and subsidy, so success means a valid block.
            let block = node
                .mine_next_block_with(addr, &never, 8, &hashes)
                .expect("mined block accepted")
                .expect("not stopped");
            assert_eq!(block.header.height, height);
        }
        assert_eq!(node.storage().tip_height().unwrap(), Some(20));
        assert!(hashes.load(Ordering::Relaxed) >= 20);

        let stopped = AtomicBool::new(true);
        let before = hashes.load(Ordering::Relaxed);
        assert!(node.mine_next_block_with(addr, &stopped, 8, &hashes).unwrap().is_none());
        assert_eq!(hashes.load(Ordering::Relaxed), before);
        assert_eq!(node.storage().tip_height().unwrap(), Some(20));
    }

    #[test]
    fn mine_next_block_respects_max_block_byte_limit() {
        let db = TestDb::new("mine_block_byte_limit");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            50_000, // tight byte cap: coinbase + two devnet transactions fit, three do not
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis succeeds");

        let chain_id = node_chain_id(&node);
        let keypairs = devnet_founder_keypairs();
        let (addr0, _pk0, _sk0) = &keypairs[0];
        let (addr1, _pk1, _sk1) = &keypairs[1];

        // Submit 6 transactions (~21 KB serialized each with ML-DSA-65 keys and signatures).
        for (i, keypair) in keypairs.iter().enumerate().take(6usize) {
            let outpoint = founder_genesis_outpoint(&node, i);
            let tx = sign_spend_tx(chain_id, outpoint, &keypair.1, &keypair.2, addr1, 999);
            node.submit_tx(tx).unwrap_or_else(|_| panic!("tx {i} accepted"));
        }
        assert_eq!(node.mempool_tx_count(), 6);

        // Sanity-check the cap admits exactly two user transactions.
        let req = node
            .storage()
            .next_block_requirements()
            .expect("requirements readable")
            .expect("genesis applied");
        let timestamp = current_unix_timestamp().max(req.min_timestamp);
        let target = req.target_for(timestamp);
        let placeholder = Transaction {
            version: 1,
            chain_id,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: block_subsidy(1),
                address: addr0.to_string(),
                unlock_height: 0,
            }],
        };
        let two_txs = Block::new(
            1,
            1,
            req.prev_hash,
            timestamp,
            target,
            0,
            vec![
                placeholder.clone(),
                // transactions cloned below
            ],
        );
        let _ = two_txs;
        let tx_size = serde_json::to_vec(&founder_genesis_tx_placeholder(&keypairs[0], chain_id))
            .expect("serialize tx")
            .len();
        // Each devnet transaction is far larger than the headroom between two and three txs.
        assert!(tx_size > 10_000, "devnet transactions are large: {tx_size} bytes");
        assert!(
            tx_size * 3 > 50_000 - BLOCK_TEMPLATE_SIZE_MARGIN,
            "three devnet transactions exceed the byte cap"
        );

        let mut remaining = 6usize;
        for height in 1..=3u64 {
            let view = node.seal_pending_block(addr0).expect("block mined");
            // Coinbase + two transactions per block under the 50,000-byte cap.
            assert_eq!(
                view.transactions.len(),
                3,
                "block {height}: coinbase + 2 transactions under byte cap"
            );
            assert_eq!(
                view.transactions[0].outputs[0].value,
                block_subsidy(height) + 2 * (42_000 * COIN_UNIT - 999),
                "block {height}: coinbase = subsidy + included fees only"
            );
            let stored = node
                .storage()
                .get_block_by_height(height)
                .expect("read block")
                .expect("block exists");
            assert!(
                serde_json::to_vec(&stored).expect("serialize block").len() <= crate::MAX_BLOCK_BYTES,
                "block {height} under MAX_BLOCK_BYTES"
            );
            remaining -= 2;
            assert_eq!(
                node.mempool_tx_count(),
                remaining,
                "unselected transactions stay in the mempool"
            );
        }
        assert_eq!(node.storage().tip_height().expect("tip readable"), Some(3));
    }

    /// Incremental (O(n)) template sizing equals the real serialized size of the block
    /// (placeholder coinbase + selected transactions, nonce = 0 before PoW) exactly,
    /// for 0, 1, 2, 50 and near-cap transactions. Selection semantics (FIFO order, stop
    /// at `max_block_txs` / `max_block_bytes - BLOCK_TEMPLATE_SIZE_MARGIN`) are unchanged.
    #[test]
    fn mine_next_block_template_sizing_exact_equality() {
        for num_txs in [0usize, 1, 2, 50] {
            let db = TestDb::new(&format!("template_sizing_{num_txs}"));
            let node = ChainNode::open_with_limits(
                &db.path,
                NetworkMode::Devnet,
                100,
                usize::MAX,
                MAX_BLOCK_TXS,
                MAX_BLOCK_BYTES,
            )
            .expect("open succeeds");
            node.bootstrap_genesis(None).expect("genesis succeeds");

            let chain_id = node_chain_id(&node);
            let keypairs = devnet_founder_keypairs();
            let (addr0, _pk0, _sk0) = &keypairs[0];
            let (addr1, _pk1, _sk1) = &keypairs[1];

            // Build `num_txs` devnet-sized transactions (ML-DSA-65 keys + signatures).
            let mut pending: Vec<Transaction> = Vec::new();
            for i in 0..num_txs {
                let kp = &keypairs[i % keypairs.len()];
                let outpoint = OutPoint { txid: [0u8; 32], vout: 0 };
                let tx = sign_spend_tx(chain_id, outpoint, &kp.1, &kp.2, addr1, 999);
                pending.push(tx);
            }

            let req = node
                .storage()
                .next_block_requirements()
                .expect("requirements readable")
                .expect("genesis applied");
            let timestamp = current_unix_timestamp().max(req.min_timestamp);
            let target = req.target_for(timestamp);
            let placeholder_coinbase = Transaction {
                version: 1,
                chain_id,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value: block_subsidy(req.height),
                    address: addr0.to_string(),
                    unlock_height: 0,
                }],
            };

            // Replicate the incremental (O(n)) estimate exactly as `mine_next_block`
            // computes it: base_len (header + placeholder coinbase) +
            // sum(tx_json.len() + 1 separator byte).
            let base_block = Block::new(
                1,
                req.height,
                req.prev_hash,
                timestamp,
                target,
                0,
                vec![placeholder_coinbase.clone()],
            );
            let base_len: usize = serde_json::to_vec(&base_block).expect("serialize base").len();

            let mut estimate = base_len;
            let mut selected: Vec<Transaction> = Vec::new();
            for tx in &pending {
                if selected.len() + 2 > MAX_BLOCK_TXS {
                    break;
                }
                let tx_json = serde_json::to_vec(tx).expect("serialize tx");
                let tx_len = tx_json.len() + 1; // separator byte
                if estimate
                    .checked_add(tx_len)
                    .expect("no overflow")
                    > MAX_BLOCK_BYTES.saturating_sub(BLOCK_TEMPLATE_SIZE_MARGIN)
                {
                    break;
                }
                estimate += tx_len;
                selected.push(tx.clone());
            }

            // Build the real block (placeholder coinbase + selected txs, nonce = 0, before PoW).
            // `Block::new` computes the merkle root once after selection.
            let mut all_txs = vec![placeholder_coinbase.clone()];
            all_txs.extend(selected.clone());
            let real_block = Block::new(1, req.height, req.prev_hash, timestamp, target, 0, all_txs);
            let real_len = serde_json::to_vec(&real_block).expect("serialize block").len();

            // Production-style placeholder-root estimate must not under-count the real size by
            // more than `BLOCK_TEMPLATE_SIZE_MARGIN` (the `debug_assert!` inside `mine_next_block`).
            assert!(
                real_len <= estimate + BLOCK_TEMPLATE_SIZE_MARGIN,
                "placeholder-root estimate {estimate} under-counts real size {real_len} by more than margin {}",
                BLOCK_TEMPLATE_SIZE_MARGIN
            );

            // Exact sizing equality: rebuild the base block sharing the real block's header
            // (including its merkle root) so the only difference is the appended transactions.
            // Each selected tx costs exactly `1 + serialized_len(tx)` (separator byte + JSON),
            // so the incremental estimate matches the real serialized size byte-for-byte.
            let mut base_block_real_root = real_block.clone();
            base_block_real_root.transactions = vec![placeholder_coinbase.clone()];
            let base_len_real_root: usize =
                serde_json::to_vec(&base_block_real_root).expect("serialize base").len();
            let mut estimate_real_root = base_len_real_root;
            for tx in &selected {
                estimate_real_root += serde_json::to_vec(tx).expect("serialize tx").len() + 1;
            }
            assert_eq!(
                estimate_real_root,
                real_len,
                "incremental estimate ({estimate_real_root}) must equal real serialized size ({real_len}) exactly"
            );
        }

        // Near-cap: a tight byte cap so selection stops before filling the block.
        {
            let db = TestDb::new("template_sizing_near_cap");
            let node = ChainNode::open_with_limits(
                &db.path,
                NetworkMode::Devnet,
                100,
                usize::MAX,
                MAX_BLOCK_TXS,
                50_000, // tight cap: coinbase + two devnet transactions fit, three do not
            )
            .expect("open succeeds");
            node.bootstrap_genesis(None).expect("genesis succeeds");

            let chain_id = node_chain_id(&node);
            let keypairs = devnet_founder_keypairs();
            let (addr0, _pk0, _sk0) = &keypairs[0];
            let (addr1, _pk1, _sk1) = &keypairs[1];

            let mut pending: Vec<Transaction> = Vec::new();
            for _ in 0..6usize {
                let kp = &keypairs[0];
                let outpoint = OutPoint { txid: [0u8; 32], vout: 0 };
                let tx = sign_spend_tx(chain_id, outpoint, &kp.1, &kp.2, addr1, 999);
                pending.push(tx);
            }

            let req = node
                .storage()
                .next_block_requirements()
                .expect("requirements readable")
                .expect("genesis applied");
            let timestamp = current_unix_timestamp().max(req.min_timestamp);
            let target = req.target_for(timestamp);
            let placeholder_coinbase = Transaction {
                version: 1,
                chain_id,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value: block_subsidy(req.height),
                    address: addr0.to_string(),
                    unlock_height: 0,
                }],
            };

            let base_block = Block::new(
                1,
                req.height,
                req.prev_hash,
                timestamp,
                target,
                0,
                vec![placeholder_coinbase.clone()],
            );
            let base_len: usize = serde_json::to_vec(&base_block).expect("serialize base").len();

            let mut estimate = base_len;
            let mut selected: Vec<Transaction> = Vec::new();
            for tx in &pending {
                if selected.len() + 2 > MAX_BLOCK_TXS {
                    break;
                }
                let tx_json = serde_json::to_vec(tx).expect("serialize tx");
                let tx_len = tx_json.len() + 1;
                if estimate
                    .checked_add(tx_len)
                    .expect("no overflow")
                    > 50_000usize.saturating_sub(BLOCK_TEMPLATE_SIZE_MARGIN)
                {
                    break;
                }
                estimate += tx_len;
                selected.push(tx.clone());
            }

            let mut all_txs = vec![placeholder_coinbase.clone()];
            all_txs.extend(selected.clone());
            let real_block = Block::new(1, req.height, req.prev_hash, timestamp, target, 0, all_txs);
            let real_len = serde_json::to_vec(&real_block).expect("serialize block").len();

            // Production-style placeholder-root estimate must not under-count the real size by
            // more than `BLOCK_TEMPLATE_SIZE_MARGIN` (the `debug_assert!` inside `mine_next_block`).
            assert!(
                real_len <= estimate + BLOCK_TEMPLATE_SIZE_MARGIN,
                "near-cap placeholder-root estimate {estimate} under-counts real size {real_len} by more than margin {}",
                BLOCK_TEMPLATE_SIZE_MARGIN
            );

            // Exact sizing equality: rebuild the base block sharing the real block's header
            // (including its merkle root) so the only difference is the appended transactions.
            let mut base_block_real_root = real_block.clone();
            base_block_real_root.transactions = vec![placeholder_coinbase.clone()];
            let base_len_real_root: usize =
                serde_json::to_vec(&base_block_real_root).expect("serialize base").len();
            let mut estimate_real_root = base_len_real_root;
            for tx in &selected {
                estimate_real_root += serde_json::to_vec(tx).expect("serialize tx").len() + 1;
            }
            assert_eq!(
                estimate_real_root,
                real_len,
                "near-cap incremental estimate ({estimate_real_root}) must equal real serialized size ({real_len}) exactly"
            );
            // Under the tight cap, only two devnet transactions fit.
            assert!(
                selected.len() <= 2,
                "near-cap selects at most 2 transactions, got {}",
                selected.len()
            );
        }
    }

    /// Placeholder transaction whose serialized size approximates a real devnet transaction
    /// (one ML-DSA-65 public key and signature), used to size the byte-cap test.
    fn founder_genesis_tx_placeholder(
        keypair: &(String, ml_dsa_65::PublicKey, ml_dsa_65::PrivateKey),
        chain_id: [u8; 32],
    ) -> Transaction {
        let (addr, pk, _sk) = keypair;
        let outpoint = OutPoint { txid: [42u8; 32], vout: 0 };
        sign_spend_tx(chain_id, outpoint, pk, _sk, addr, 999)
    }

    // ----- get_supply_stats tests -----

    #[test]
    fn supply_stats_genesis_only_invariants() {
        let db = TestDb::new("supply_genesis_only");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        let stats = node.get_supply_stats().expect("get_supply_stats");

        assert_eq!(stats.network, "devnet");
        assert_eq!(stats.tip_height, 0);
        assert_eq!(stats.max_supply_units, MAX_SUPPLY_UNITS);

        let premine_units: u64 = 210_000 * COIN_UNIT * FOUNDER_WALLET_COUNT as u64;
        assert_eq!(stats.total_minted_units, premine_units);
        assert_eq!(stats.premine_units, premine_units);
        assert_eq!(stats.mined_pow_units, 0);
        assert_eq!(stats.remaining_units, MAX_SUPPLY_UNITS - premine_units);

        // All 12 founder vesting tranches are locked at tip 0.
        let founder_locked: u64 = 168_000 * COIN_UNIT * FOUNDER_WALLET_COUNT as u64;
        assert_eq!(stats.founder_locked_units, founder_locked);

        // Only the genesis-unlocked tranche circulates at tip 0.
        let circulating: u64 = 42_000 * COIN_UNIT * FOUNDER_WALLET_COUNT as u64;
        assert_eq!(stats.circulating_units, circulating);
        assert_eq!(stats.immature_coinbase_units, 0);

        assert_eq!(
            stats.circulating_units
                .checked_add(stats.founder_locked_units)
                .and_then(|v| v.checked_add(stats.immature_coinbase_units)),
            Some(stats.total_minted_units),
            "circulating + founder_locked + immature == total_minted"
        );
        assert!(stats.total_minted_units <= stats.max_supply_units);

        // Devnet genesis target == POW_LIMIT => difficulty 1.0.
        assert_eq!(stats.difficulty, 1.0);
        assert_eq!(stats.current_subsidy_units, block_subsidy(1));
        assert_eq!(stats.halvings_done, 0);
        assert_eq!(stats.blocks_to_next_halving, HALVING_INTERVAL_BLOCKS - 1);
        assert_eq!(stats.next_founder_unlock_height, Some(BLOCKS_PER_MONTH));
        assert_eq!(
            stats.next_founder_unlock_units,
            FOUNDER_MONTHLY_TRANCHE_UNITS * FOUNDER_WALLET_COUNT as u64
        );

        // Cache: same tip returns an identical object.
        let stats2 = node.get_supply_stats().expect("cached get_supply_stats");
        assert_eq!(stats, stats2);
    }

    #[test]
    fn supply_stats_mined_pow_after_k_blocks() {
        let db = TestDb::new("supply_mined_pow");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        let founder_addr = &devnet_founder_addresses()[0];
        let k: u64 = 5;
        for _ in 0..k {
            node.mine_next_block(founder_addr, &std::sync::atomic::AtomicBool::new(false))
                .expect("block mined");
        }

        let stats = node.get_supply_stats().expect("get_supply_stats");
        assert_eq!(stats.tip_height, k);

        let expected_mined: u64 = (1..=k).map(block_subsidy).sum();
        assert_eq!(stats.mined_pow_units, expected_mined);
        assert_eq!(
            stats.total_minted_units,
            stats.premine_units + expected_mined
        );
        assert_eq!(
            stats.circulating_units
                .checked_add(stats.founder_locked_units)
                .and_then(|v| v.checked_add(stats.immature_coinbase_units)),
            Some(stats.total_minted_units),
        );
    }

    #[test]
    fn supply_stats_immature_coinbase_boundary() {
        let db = TestDb::new("supply_immature_boundary");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        let chain_id = node_chain_id(&node);
        let keypairs = devnet_founder_keypairs();
        let founder_addr = &devnet_founder_addresses()[0];
        let (addr1, _pk1, _sk1) = &keypairs[1];

        // Give block 1's coinbase a distinguishable value by including a 1-coin fee.
        let outpoint = founder_genesis_outpoint(&node, 0);
        let fee_tx = sign_spend_tx(
            chain_id,
            outpoint,
            &keypairs[0].1,
            &keypairs[0].2,
            addr1,
            42_000 * COIN_UNIT - COIN_UNIT,
        );
        node.submit_tx(fee_tx).expect("fee tx accepted");

        // Block 1 (h = 1): coinbase = subsidy + COIN_UNIT.
        node.mine_next_block(founder_addr, &std::sync::atomic::AtomicBool::new(false))
            .expect("block 1 mined");
        let subsidy = block_subsidy(1);
        let h: u64 = 1;

        // Mine up to tip = h + COINBASE_MATURITY - 1 = 100: block 1's coinbase is immature.
        for _ in (h + 1)..=(h + COINBASE_MATURITY - 1) {
            node.mine_next_block(founder_addr, &std::sync::atomic::AtomicBool::new(false))
                .expect("block mined");
        }
        let stats_at_99 = node.get_supply_stats().expect("stats at tip = h+99");
        // Blocks 1..=100 immature: block 1 pays subsidy + COIN_UNIT, the rest subsidy.
        assert_eq!(
            stats_at_99.immature_coinbase_units,
            100 * subsidy + COIN_UNIT,
            "at tip = h+99 block 1's coinbase counts as immature"
        );

        // Mine one more block to tip = h + COINBASE_MATURITY = 101: block 1 matures out.
        node.mine_next_block(founder_addr, &std::sync::atomic::AtomicBool::new(false))
            .expect("block 101 mined");
        let stats_at_100 = node.get_supply_stats().expect("stats at tip = h+100");
        // Blocks 2..=101 immature, all subsidy-only: block 1 excluded.
        assert_eq!(
            stats_at_100.immature_coinbase_units,
            100 * subsidy,
            "at tip = h+100 block 1's coinbase no longer counts as immature"
        );
    }

    #[test]
    fn supply_stats_founder_unlock_boundary() {
        // Custom genesis with small founder vesting unlock heights so the
        // unlock_height - 1 vs unlock_height boundary can be exercised without
        // mining to the real 86,400-block month boundary.
        let db = TestDb::new("supply_founders_unlock");
        let storage =
            ChainStorage::open(&db.path).expect("custom-genesis storage opens");
        let timestamp = 1_700_000_000;
        let addrs = devnet_founder_addresses();

        // Founder 0: unlocked tranche at height 0 plus vested tranches unlocking at
        // heights 2 and 4. Every other founder gets only the unlocked tranche.
        let mut genesis_outputs: Vec<TxOutput> = Vec::new();
        for (i, addr) in addrs.iter().enumerate() {
            genesis_outputs.push(TxOutput {
                value: 42_000 * COIN_UNIT,
                address: addr.clone(),
                unlock_height: 0,
            });
            if i == 0 {
                genesis_outputs.push(TxOutput {
                    value: 14_000 * COIN_UNIT,
                    address: addr.clone(),
                    unlock_height: 2,
                });
                genesis_outputs.push(TxOutput {
                    value: 14_000 * COIN_UNIT,
                    address: addr.clone(),
                    unlock_height: 4,
                });
            }
        }
        let genesis_tx = Transaction {
            version: 1,
            chain_id: crate::GENESIS_CHAIN_ID,
            inputs: vec![],
            outputs: genesis_outputs,
        };
        let genesis_block = crate::Block::new(
            1,
            0,
            [0u8; 32],
            timestamp,
            DEVNET_GENESIS_TARGET,
            0,
            vec![genesis_tx],
        );
        storage
            .apply_block_at(&genesis_block, timestamp)
            .expect("custom genesis applies");

        let node = ChainNode::from_storage(storage, NetworkMode::Devnet);

        // tip = 0: both vested tranches (2 and 4) are locked.
        let stats0 = node.get_supply_stats().expect("stats at tip 0");
        let both_locked: u64 = 2 * 14_000 * COIN_UNIT;
        assert_eq!(stats0.founder_locked_units, both_locked);
        assert_eq!(stats0.next_founder_unlock_height, Some(BLOCKS_PER_MONTH));

        let founder_addr = &devnet_founder_addresses()[0];

        // tip = 1 (= unlock_height - 1 for height 2): tranche at 2 still locked.
        node.mine_next_block(founder_addr, &std::sync::atomic::AtomicBool::new(false))
            .expect("block 1 mined");
        assert_eq!(node.storage().tip_height().expect("tip readable"), Some(1));
        let stats1 = node.get_supply_stats().expect("stats at tip 1");
        assert_eq!(
            stats1.founder_locked_units, both_locked,
            "at unlock_height - 1 the tranche is still locked"
        );

        // tip = 2 (= unlock_height): tranche at 2 unlocks, only tranche at 4 locked.
        node.mine_next_block(founder_addr, &std::sync::atomic::AtomicBool::new(false))
            .expect("block 2 mined");
        assert_eq!(node.storage().tip_height().expect("tip readable"), Some(2));
        let stats2 = node.get_supply_stats().expect("stats at tip 2");
        let only_tranche_4: u64 = 14_000 * COIN_UNIT;
        assert_eq!(
            stats2.founder_locked_units, only_tranche_4,
            "at unlock_height the tranche unlocks"
        );
    }

    #[test]
    fn supply_stats_cache_refreshes_after_new_block() {
        let db = TestDb::new("supply_cache");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        let before = node.get_supply_stats().expect("initial stats");
        let before_tip_hash = before.tip_hash.clone();
        // Same tip -> cached, identical object.
        assert_eq!(node.get_supply_stats().expect("cached"), before);

        // New block -> new tip hash -> refreshed stats.
        let founder_addr = &devnet_founder_addresses()[0];
        node.mine_next_block(founder_addr, &std::sync::atomic::AtomicBool::new(false))
            .expect("block mined");
        let after = node.get_supply_stats().expect("refreshed stats");
        assert_ne!(after.tip_hash, before_tip_hash);
        assert_eq!(after.tip_height, before.tip_height + 1);
        assert_eq!(
            after.total_minted_units,
            before.total_minted_units + block_subsidy(1)
        );
    }

    #[test]
    fn supply_stats_rpc_returns_fields() {
        let db = TestDb::new("supply_rpc");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        // No params (null) accepted.
        let req = crate::rpc::JsonRpcRequest {
            jsonrpc: None,
            id: serde_json::Value::Null,
            method: "get_supply_stats".to_string(),
            params: serde_json::Value::Null,
        };
        let resp = crate::rpc::dispatch_rpc(req, &node);
        assert!(resp.error.is_none(), "unexpected RPC error: {:?}", resp.error);
        let result = resp.result.expect("result present");
        assert!(result.is_object());
        assert_eq!(result["network"].as_str(), Some("devnet"));
        assert_eq!(result["tip_height"].as_u64(), Some(0));
        assert_eq!(result["difficulty"].as_f64(), Some(1.0));
        assert_eq!(
            result["current_subsidy_units"].as_u64(),
            Some(block_subsidy(1))
        );

        // Empty object params accepted.
        let req2 = crate::rpc::JsonRpcRequest {
            jsonrpc: None,
            id: serde_json::Value::Null,
            method: "get_supply_stats".to_string(),
            params: serde_json::json!({}),
        };
        let resp2 = crate::rpc::dispatch_rpc(req2, &node);
        assert!(resp2.error.is_none());
    }

    // ----- get_miner_stats tests -----

    #[test]
    fn miner_stats_two_miners_alternating() {
        let db = TestDb::new("miner_alt");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        let addr0 = &devnet_founder_addresses()[0];
        let addr1 = &devnet_founder_addresses()[1];
        // Blocks 1,3,5,7 -> addr0 (4 blocks); blocks 2,4,6 -> addr1 (3 blocks).
        for i in 1..=7 {
            let who = if i % 2 == 1 { addr0 } else { addr1 };
            node.mine_next_block(who, &std::sync::atomic::AtomicBool::new(false))
                .expect("block mined");
        }
        assert_eq!(node.storage().tip_height().expect("tip readable"), Some(7));

        // Default window (1000) covers all 7 mined blocks.
        let stats = node.get_miner_stats(1000).expect("get_miner_stats");
        assert_eq!(stats.tip_height, 7);
        assert_eq!(stats.window_blocks, 7);
        assert_eq!(stats.miners.len(), 2);
        // Sorted by blocks desc.
        assert_eq!(stats.miners[0].address, addr0.as_str());
        assert_eq!(stats.miners[0].blocks, 4);
        assert!((stats.miners[0].share - 4.0 / 7.0).abs() < 1e-9);
        assert_eq!(stats.miners[1].address, addr1.as_str());
        assert_eq!(stats.miners[1].blocks, 3);
        assert!((stats.miners[1].share - 3.0 / 7.0).abs() < 1e-9);
        // Shares sum to 1.0.
        let share_sum: f64 = stats.miners.iter().map(|m| m.share).sum();
        assert!((share_sum - 1.0).abs() < 1e-9);
    }

    #[test]
    fn miner_stats_window_larger_than_chain() {
        let db = TestDb::new("miner_big_window");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        let addr0 = &devnet_founder_addresses()[0];
        for _ in 1..=3 {
            node.mine_next_block(addr0, &std::sync::atomic::AtomicBool::new(false))
                .expect("block mined");
        }
        // Requested 1000 but chain only has 3 mined blocks -> window_blocks == 3.
        let stats = node.get_miner_stats(1000).expect("get_miner_stats");
        assert_eq!(stats.tip_height, 3);
        assert_eq!(stats.window_blocks, 3);
        assert_eq!(stats.miners.len(), 1);
        assert_eq!(stats.miners[0].address, addr0.as_str());
        assert_eq!(stats.miners[0].blocks, 3);
        assert!((stats.miners[0].share - 1.0).abs() < 1e-9);
    }

    #[test]
    fn miner_stats_clamp_blocks() {
        let db = TestDb::new("miner_clamp");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        let addr0 = &devnet_founder_addresses()[0];
        for _ in 1..=5 {
            node.mine_next_block(addr0, &std::sync::atomic::AtomicBool::new(false))
                .expect("block mined");
        }

        // blocks = 0 clamps to 1: only the last block's miner is in the window.
        let stats = node.get_miner_stats(0).expect("clamp 0 -> 1");
        assert_eq!(stats.window_blocks, 1);
        assert_eq!(stats.miners[0].blocks, 1);

        // blocks = 5000 clamps to 2000: all 5 mined blocks are in the window.
        let stats = node.get_miner_stats(5000).expect("clamp 5000 -> 2000");
        assert_eq!(stats.window_blocks, 5);
        assert_eq!(stats.miners[0].blocks, 5);
    }

    #[test]
    fn miner_stats_cache_refreshes_after_new_block() {
        let db = TestDb::new("miner_cache");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        let addr0 = &devnet_founder_addresses()[0];
        let before = node.get_miner_stats(1000).expect("initial stats");
        assert_eq!(before.tip_height, 0);
        assert_eq!(before.window_blocks, 0);
        assert!(before.miners.is_empty());
        // Same tip -> cached, identical object.
        assert_eq!(node.get_miner_stats(1000).expect("cached"), before);

        // New block -> new tip hash -> refreshed stats.
        node.mine_next_block(addr0, &std::sync::atomic::AtomicBool::new(false))
            .expect("block mined");
        let after = node.get_miner_stats(1000).expect("refreshed stats");
        assert_ne!(after.tip_height, before.tip_height);
        assert_eq!(after.tip_height, before.tip_height + 1);
        assert_eq!(after.window_blocks, 1);
        assert_eq!(after.miners[0].blocks, 1);
    }

    #[test]
    fn miner_stats_rpc_default_and_params() {
        let db = TestDb::new("miner_rpc");
        let node = ChainNode::open_with_limits(
            &db.path,
            NetworkMode::Devnet,
            100,
            usize::MAX,
            crate::MAX_BLOCK_TXS,
            crate::MAX_BLOCK_BYTES,
        )
        .expect("open succeeds");
        node.bootstrap_genesis(None).expect("genesis bootstraps");

        let addr0 = &devnet_founder_addresses()[0];
        node.mine_next_block(addr0, &std::sync::atomic::AtomicBool::new(false))
            .expect("block mined");

        // Null params -> default 1000.
        let req = crate::rpc::JsonRpcRequest {
            jsonrpc: None,
            id: serde_json::Value::Null,
            method: "get_miner_stats".to_string(),
            params: serde_json::Value::Null,
        };
        let resp = crate::rpc::dispatch_rpc(req, &node);
        assert!(resp.error.is_none());
        let result = resp.result.expect("result present");
        assert_eq!(result["window_blocks"].as_u64(), Some(1));

        // {"blocks": 2} window.
        let req2 = crate::rpc::JsonRpcRequest {
            jsonrpc: None,
            id: serde_json::Value::Null,
            method: "get_miner_stats".to_string(),
            params: serde_json::json!({"blocks": 2}),
        };
        let resp2 = crate::rpc::dispatch_rpc(req2, &node);
        assert!(resp2.error.is_none());
        let result2 = resp2.result.expect("result present");
        assert_eq!(result2["window_blocks"].as_u64(), Some(1));

        // Array form [2].
        let req3 = crate::rpc::JsonRpcRequest {
            jsonrpc: None,
            id: serde_json::Value::Null,
            method: "get_miner_stats".to_string(),
            params: serde_json::json!([2]),
        };
        let resp3 = crate::rpc::dispatch_rpc(req3, &node);
        assert!(resp3.error.is_none());
        let result3 = resp3.result.expect("result present");
        assert_eq!(result3["window_blocks"].as_u64(), Some(1));
    }
}
