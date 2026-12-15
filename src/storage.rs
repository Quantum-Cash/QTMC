#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::Path;

use redb::{Database, MultimapTableDefinition, ReadableTable, Table, TableDefinition};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use fips204::ml_dsa_65;

use crate::pow::{
    median_time_past, meets_target, next_target, Target, MAX_FUTURE_BLOCK_TIME_SECS, MTP_WINDOW,
    POW_LIMIT,
};
use crate::{
    block_subsidy, chain_id_from_genesis_hash, compute_merkle_root, COINBASE_MATURITY,
    derive_address, GENESIS_CHAIN_ID, is_valid_address, validate_spend, Block, BlockHeader,
    ConsensusError, MAX_BLOCK_BYTES, OutPoint, TxOutput, MAX_SUPPLY_UNITS,
};

const BLOCKS_BY_HEIGHT: TableDefinition<u64, &[u8]> = TableDefinition::new("blocks_by_height");
const BLOCKS_BY_HASH: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("blocks_by_hash");
const BLOCK_HASH_TO_HEIGHT: TableDefinition<&[u8; 32], u64> =
    TableDefinition::new("block_hash_to_height");
const UTXOS: TableDefinition<&[u8; 36], &[u8]> = TableDefinition::new("utxos");
const ADDRESS_UTXOS: MultimapTableDefinition<&str, &[u8; 36]> =
    MultimapTableDefinition::new("address_utxos");
const BLOCK_UNDO: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("block_undo");
const BLOCK_WORK: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("block_work");
const CHAIN_META: TableDefinition<&str, &[u8]> = TableDefinition::new("chain_meta");

/// Maximum number of side-chain / unconnected blocks retained before pruning the oldest.
/// Prevents a peer from filling disk by storing many valid but non-best-chain blocks.
const MAX_UNCONNECTED_BLOCKS: usize = 10_000;

/// Tracks insertion-ordered hashes of blocks stored via `store_unvalidated_block` that
/// are not (yet) on the best chain. Used to enforce `MAX_UNCONNECTED_BLOCKS`.
const UNCONNECTED_BLOCKS: TableDefinition<&[u8; 32], u64> =
    TableDefinition::new("unconnected_blocks");

const META_TIP_HEIGHT: &str = "tip_height";
const META_TIP_HASH: &str = "tip_hash";
const META_TOTAL_MINTED: &str = "total_minted_units";
const META_CHAIN_ID: &str = "chain_id";
/// Best-chain tip hash (block with the highest cumulative work), used for fork choice.
const META_BEST_TIP_HASH: &str = "best_tip_hash";
/// Cumulative work of the best-chain tip.
const META_BEST_TIP_WORK: &str = "best_tip_work";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTip {
    pub height: u64,
    pub hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressBalance {
    pub spendable: u64,
    pub locked: u64,
    pub total: u64,
    pub current_height: Option<u64>,
}

/// Undo data recorded when a block is applied, sufficient to reverse that block's
/// effect on the UTXO set, address index, and chain metadata. Stored keyed by
/// block hash so a reorg can roll back the old branch before activating a new one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoData {
    /// UTXOs spent by this block (outpoint + output data), to be restored on undo.
    pub spent_utxos: Vec<(OutPoint, TxOutput)>,
    /// Outpoints added by this block (all transaction outputs including coinbase),
    /// to be removed on undo.
    pub added_outpoints: Vec<OutPoint>,
    /// Chain tip immediately before this block was applied.
    pub prev_tip: ChainTip,
    /// Cumulative total minted units immediately before this block was applied.
    pub prev_total_minted: u64,
}

/// Result of activating the best chain: describes the blocks undone and applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReorg {
    pub old_tip: Option<ChainTip>,
    pub new_tip: Option<ChainTip>,
    pub undone_blocks: Vec<[u8; 32]>,
    pub applied_blocks: Vec<[u8; 32]>,
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Redb(Box<redb::Error>),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("consensus validation failed: {0}")]
    Consensus(#[from] ConsensusError),
    #[error("corrupted chain metadata for key '{0}'")]
    CorruptedMetadata(&'static str),
    #[error("unexpected block height: expected {expected}, got {got}")]
    UnexpectedBlockHeight { expected: u64, got: u64 },
    #[error("previous block hash mismatch")]
    PrevHashMismatch,
    #[error("block contains no transactions")]
    EmptyBlock,
    #[error("block merkle root mismatch")]
    InvalidMerkleRoot,
    #[error("coinbase transaction must have no inputs and at least one output")]
    InvalidCoinbase,
    #[error("block timestamp {timestamp} is not after median-time-past {median_time_past}")]
    TimestampNotAfterMedian {
        timestamp: u64,
        median_time_past: u64,
    },
    #[error("block timestamp {timestamp} is too far in the future (max allowed {max_allowed})")]
    TimestampTooFarInFuture { timestamp: u64, max_allowed: u64 },
    #[error("block difficulty target does not match the consensus-required target")]
    InvalidDifficultyTarget,
    #[error("block SHA3-256 proof-of-work does not meet its target")]
    InsufficientProofOfWork,
    #[error("referenced UTXO does not exist or was already spent: {0:?}")]
    MissingUtxo(OutPoint),
    #[error("block not found: {0:?}")]
    BlockNotFound([u8; 32]),
}

macro_rules! impl_from_redb {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl From<$ty> for StorageError {
                fn from(err: $ty) -> Self {
                    Self::Redb(Box::new(redb::Error::from(err)))
                }
            }
        )+
    };
}

impl_from_redb!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
);

/// Persistent ACID blockchain storage backed by `redb`.
pub struct ChainStorage {
    db: Database,
}

impl ChainStorage {
    /// Open or create a `redb` chain database at `path` and ensure all tables exist.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let db = Database::create(path)?;
        let write_txn = db.begin_write()?;
        {
            let _ = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let _ = write_txn.open_table(BLOCKS_BY_HASH)?;
            let _ = write_txn.open_table(BLOCK_HASH_TO_HEIGHT)?;
            let _ = write_txn.open_table(UTXOS)?;
            let _ = write_txn.open_multimap_table(ADDRESS_UTXOS)?;
            let _ = write_txn.open_table(BLOCK_UNDO)?;
            let _ = write_txn.open_table(BLOCK_WORK)?;
            let _ = write_txn.open_table(CHAIN_META)?;
            let _ = write_txn.open_table(UNCONNECTED_BLOCKS)?;
        }
        write_txn.commit()?;

        Ok(Self { db })
    }

    /// Return the current chain tip (`height` and `hash`), or `None` if no blocks are stored.
    pub fn tip(&self) -> Result<Option<ChainTip>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(CHAIN_META)?;
        read_tip_from_meta(&meta)
    }

    /// Return the current tip height, or `None` if the chain is empty.
    pub fn tip_height(&self) -> Result<Option<u64>, StorageError> {
        Ok(self.tip()?.map(|t| t.height))
    }

    /// Return cumulative newly minted base units across all applied blocks.
    pub fn total_minted_units(&self) -> Result<u64, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(CHAIN_META)?;
        read_u64_meta(&meta, META_TOTAL_MINTED).map(|v| v.unwrap_or(0))
    }

    /// Return the chain identifier derived from the Block 0 genesis hash, or `None`
    /// before genesis has been bootstrapped.
    pub fn chain_id(&self) -> Result<Option<[u8; 32]>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(CHAIN_META)?;
        match meta.get(META_CHAIN_ID)? {
            Some(guard) => {
                let bytes = guard.value();
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| StorageError::CorruptedMetadata(META_CHAIN_ID))?;
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }

    /// Fetch a persisted block by height.
    pub fn get_block_by_height(&self, height: u64) -> Result<Option<Block>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let blocks = read_txn.open_table(BLOCKS_BY_HEIGHT)?;
        match blocks.get(height)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(bytes.value())?)),
            None => Ok(None),
        }
    }

    /// Fetch a persisted block by its 32-byte header hash.
    /// Height of `hash` on the ACTIVE chain (hash->height index only, no block read).
    /// `None` for unknown or side-chain blocks.
    pub fn active_height_of(&self, hash: &[u8; 32]) -> Result<Option<u64>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let hash_idx = read_txn.open_table(BLOCK_HASH_TO_HEIGHT)?;
        Ok(hash_idx.get(hash)?.map(|g| g.value()))
    }

    pub fn get_block_by_hash(&self, hash: &[u8; 32]) -> Result<Option<Block>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let hash_idx = read_txn.open_table(BLOCK_HASH_TO_HEIGHT)?;
        let Some(height_guard) = hash_idx.get(hash)? else {
            return Ok(None);
        };
        let height = height_guard.value();
        let blocks = read_txn.open_table(BLOCKS_BY_HEIGHT)?;
        match blocks.get(height)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(bytes.value())?)),
            None => Ok(None),
        }
    }

    /// Fetch a single unspent output by `OutPoint`.
    pub fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<TxOutput>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let utxos = read_txn.open_table(UTXOS)?;
        let key = outpoint.to_bytes();
        match utxos.get(&key)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(bytes.value())?)),
            None => Ok(None),
        }
    }

    /// Fetch all unspent outputs currently owned by `address`.
    pub fn get_utxos_for_address(
        &self,
        address: &str,
    ) -> Result<Vec<(OutPoint, TxOutput)>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let addr_utxos = read_txn.open_multimap_table(ADDRESS_UTXOS)?;
        let utxos = read_txn.open_table(UTXOS)?;

        let mut results = Vec::new();
        for key_guard in addr_utxos.get(address)? {
            let key_bytes = *key_guard?.value();
            if let Some(utxo_bytes) = utxos.get(&key_bytes)? {
                let output: TxOutput = serde_json::from_slice(utxo_bytes.value())?;
                results.push((OutPoint::from_bytes(&key_bytes), output));
            }
        }
        Ok(results)
    }

    /// Compute spendable, time-locked, and total balance for `address` at the current tip height.
    pub fn get_balance(&self, address: &str) -> Result<AddressBalance, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(CHAIN_META)?;
        let current_height = read_tip_from_meta(&meta)?.map(|t| t.height);

        let Some(height) = current_height else {
            return Ok(AddressBalance {
                spendable: 0,
                locked: 0,
                total: 0,
                current_height: None,
            });
        };

        let addr_utxos = read_txn.open_multimap_table(ADDRESS_UTXOS)?;
        let utxos = read_txn.open_table(UTXOS)?;

        let mut spendable: u64 = 0;
        let mut locked: u64 = 0;
        for key_guard in addr_utxos.get(address)? {
            let key_bytes = *key_guard?.value();
            if let Some(utxo_bytes) = utxos.get(&key_bytes)? {
                let output: TxOutput = serde_json::from_slice(utxo_bytes.value())?;
                if height >= output.unlock_height {
                    spendable = spendable
                        .checked_add(output.value)
                        .ok_or(ConsensusError::Overflow)?;
                } else {
                    locked = locked
                        .checked_add(output.value)
                        .ok_or(ConsensusError::Overflow)?;
                }
            }
        }

        let total = spendable
            .checked_add(locked)
            .ok_or(ConsensusError::Overflow)?;

        Ok(AddressBalance {
            spendable,
            locked,
            total,
            current_height: Some(height),
        })
    }

    /// Atomically validate and apply `block` to persistent state.
    ///
    /// On any validation or persistence error, the `redb` write transaction is dropped
    /// uncommitted so all block, UTXO, and metadata state remains unchanged.
    pub fn apply_block(&self, block: &Block) -> Result<(), StorageError> {
        self.apply_block_at(block, unix_now())
    }

    /// Same as [`apply_block`](Self::apply_block) with an explicit validator clock
    /// (`now_unix`, seconds) so timestamp bounds are deterministic under test.
    pub fn apply_block_at(&self, block: &Block, now_unix: u64) -> Result<(), StorageError> {
        if block.transactions.is_empty() {
            return Err(StorageError::EmptyBlock);
        }

        // Consensus header bounds.
        if block.header.version != crate::BLOCK_VERSION {
            return Err(ConsensusError::UnsupportedBlockVersion {
                expected: crate::BLOCK_VERSION,
                got: block.header.version,
            }
            .into());
        }
        if block.transactions.len() > crate::MAX_BLOCK_TXS {
            return Err(ConsensusError::TooManyBlockTransactions {
                got: block.transactions.len(),
                max: crate::MAX_BLOCK_TXS,
            }
            .into());
        }

        let expected_merkle = compute_merkle_root(&block.transactions);
        if block.header.merkle_root != expected_merkle {
            return Err(StorageError::InvalidMerkleRoot);
        }

        let coinbase = &block.transactions[0];
        if !coinbase.inputs.is_empty() || coinbase.outputs.is_empty() {
            return Err(StorageError::InvalidCoinbase);
        }

        // Consensus: block serialized size must not exceed MAX_BLOCK_BYTES.
        let serialized = serde_json::to_vec(block)?;
        if serialized.len() > MAX_BLOCK_BYTES {
            return Err(ConsensusError::BlockTooLarge {
                got: serialized.len(),
                max: MAX_BLOCK_BYTES,
            }
            .into());
        }

        let mut coinbase_output_sum: u64 = 0;
        for out in &coinbase.outputs {
            if !is_valid_address(&out.address) {
                return Err(ConsensusError::InvalidAddress.into());
            }
            coinbase_output_sum = coinbase_output_sum
                .checked_add(out.value)
                .ok_or(ConsensusError::Overflow)?;
        }

        let write_txn = self.db.begin_write()?;
        {
            let mut blocks = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut blocks_by_hash = write_txn.open_table(BLOCKS_BY_HASH)?;
            let mut hash_idx = write_txn.open_table(BLOCK_HASH_TO_HEIGHT)?;
            let mut utxos = write_txn.open_table(UTXOS)?;
            let mut addr_utxos = write_txn.open_multimap_table(ADDRESS_UTXOS)?;
            let mut block_undo = write_txn.open_table(BLOCK_UNDO)?;
            let mut block_work = write_txn.open_table(BLOCK_WORK)?;
            let mut meta = write_txn.open_table(CHAIN_META)?;

            // 1. Validate chain continuity
            let current_tip = read_tip_from_meta(&meta)?;
            match current_tip {
                None => {
                    if block.header.height != 0 {
                        return Err(StorageError::UnexpectedBlockHeight {
                            expected: 0,
                            got: block.header.height,
                        });
                    }
                    if block.header.prev_hash != [0u8; 32] {
                        return Err(StorageError::PrevHashMismatch);
                    }
                    // Genesis is a fixed premine block: no PoW, but its target seeds difficulty.
                    if block.header.target == [0u8; 32] || block.header.target > POW_LIMIT {
                        return Err(StorageError::InvalidDifficultyTarget);
                    }
                }
                Some(ref tip) => {
                    let expected_height = tip
                        .height
                        .checked_add(1)
                        .ok_or(ConsensusError::Overflow)?;
                    if block.header.height != expected_height {
                        return Err(StorageError::UnexpectedBlockHeight {
                            expected: expected_height,
                            got: block.header.height,
                        });
                    }
                    if block.header.prev_hash != tip.hash {
                        return Err(StorageError::PrevHashMismatch);
                    }

                    // Cheap header rules first: timestamp bounds, difficulty, then PoW.
                    let (parent, mtp) = parent_and_mtp(&blocks, tip.height)?;
                    if block.header.timestamp <= mtp {
                        return Err(StorageError::TimestampNotAfterMedian {
                            timestamp: block.header.timestamp,
                            median_time_past: mtp,
                        });
                    }
                    let max_allowed = now_unix.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
                    if block.header.timestamp > max_allowed {
                        return Err(StorageError::TimestampTooFarInFuture {
                            timestamp: block.header.timestamp,
                            max_allowed,
                        });
                    }
                    let expected_target =
                        next_target(&parent.target, parent.timestamp, block.header.timestamp);
                    if block.header.target != expected_target {
                        return Err(StorageError::InvalidDifficultyTarget);
                    }
                    if !meets_target(&block.header.pow_hash(), &block.header.target) {
                        return Err(StorageError::InsufficientProofOfWork);
                    }
                }
            }

            // Chain-bound replay protection: every transaction must commit to this
            // chain's chain_id. Genesis transactions use GENESIS_CHAIN_ID; all
            // subsequent transactions must match the chain_id derived from the
            // genesis hash and stored in chain metadata.
            let is_genesis = current_tip.is_none();
            let stored_chain_id = if !is_genesis {
                match meta.get(META_CHAIN_ID)? {
                    Some(guard) => {
                        let bytes = guard.value();
                        Some(
                            bytes
                                .try_into()
                                .map_err(|_| StorageError::CorruptedMetadata(META_CHAIN_ID))?,
                        )
                    }
                    None => None,
                }
            } else {
                None
            };
            for tx in &block.transactions {
                let expected = if is_genesis {
                    GENESIS_CHAIN_ID
                } else {
                    stored_chain_id
                        .ok_or_else(|| StorageError::CorruptedMetadata(META_CHAIN_ID))?
                };
                if tx.chain_id != expected {
                    return Err(
                        ConsensusError::TransactionChainIdMismatch {
                            expected,
                            got: tx.chain_id,
                        }
                        .into(),
                    );
                }
            }

            // On genesis, persist the chain_id derived from the Block 0 hash so
            // every later block can enforce it.
            if is_genesis {
                let genesis_hash = block.hash();
                let derived_chain_id = chain_id_from_genesis_hash(&genesis_hash);
                meta.insert(META_CHAIN_ID, derived_chain_id.as_slice())?;
            }

            let total_minted = read_u64_meta(&meta, META_TOTAL_MINTED)?.unwrap_or(0);

            // 2. Validate & apply non-coinbase transactions, pre-filtering before ML-DSA-65 checks
            // Collect undo data: spent UTXOs to restore, and added outpoints to remove on rollback.
            let mut spent_utxos: Vec<(OutPoint, TxOutput)> = Vec::new();
            let mut added_outpoints: Vec<OutPoint> = Vec::new();
            let mut total_fees: u64 = 0;
            for tx in &block.transactions[1..] {
                if tx.inputs.is_empty() || tx.outputs.is_empty() {
                    return Err(ConsensusError::EmptyTransaction.into());
                }

                // Consensus transaction bounds: version, input/output counts, and size.
                if tx.version != crate::TX_VERSION {
                    return Err(ConsensusError::UnsupportedTxVersion {
                        expected: crate::TX_VERSION,
                        got: tx.version,
                    }
                    .into());
                }
                if tx.inputs.len() > crate::MAX_TX_INPUTS {
                    return Err(ConsensusError::TooManyInputs {
                        got: tx.inputs.len(),
                        max: crate::MAX_TX_INPUTS,
                    }
                    .into());
                }
                if tx.outputs.len() > crate::MAX_TX_OUTPUTS {
                    return Err(ConsensusError::TooManyOutputs {
                        got: tx.outputs.len(),
                        max: crate::MAX_TX_OUTPUTS,
                    }
                    .into());
                }
                let tx_size = tx.serialized_size();
                if tx_size > crate::MAX_TX_BYTES {
                    return Err(ConsensusError::TransactionTooLarge {
                        got: tx_size,
                        max: crate::MAX_TX_BYTES,
                    }
                    .into());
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

                let mut seen_inputs = HashSet::with_capacity(tx.inputs.len());
                let mut resolved_inputs = Vec::with_capacity(tx.inputs.len());
                let mut input_sum: u64 = 0;

                // Cheap pre-filters before running lattice signature verification
                for input in &tx.inputs {
                    if !seen_inputs.insert(input.prev_out.clone()) {
                        return Err(ConsensusError::DuplicateInput.into());
                    }
                    if input.public_key.len() != ml_dsa_65::PK_LEN {
                        return Err(ConsensusError::InvalidPublicKeyLength {
                            got: input.public_key.len(),
                            expected: ml_dsa_65::PK_LEN,
                        }
                        .into());
                    }

                    let outpoint_key = input.prev_out.to_bytes();
                    let utxo: TxOutput = match utxos.get(&outpoint_key)? {
                        Some(bytes) => serde_json::from_slice(bytes.value())?,
                        None => return Err(StorageError::MissingUtxo(input.prev_out.clone())),
                    };

                    if block.header.height < utxo.unlock_height {
                        return Err(ConsensusError::UtxoLocked {
                            unlock_height: utxo.unlock_height,
                            current_height: block.header.height,
                        }
                        .into());
                    }

                    if derive_address(&input.public_key) != utxo.address {
                        return Err(ConsensusError::AddressMismatch.into());
                    }

                    input_sum = input_sum
                        .checked_add(utxo.value)
                        .ok_or(ConsensusError::Overflow)?;
                    resolved_inputs.push((outpoint_key, utxo));
                }

                if output_sum > input_sum {
                    return Err(ConsensusError::InsufficientInputs.into());
                }

                // Expensive ML-DSA-65 signature verification after all cheap checks pass
                let signing_digest = tx.signing_digest();
                for input in tx.inputs.iter() {
                    if input.signature.len() != ml_dsa_65::SIG_LEN {
                        return Err(ConsensusError::InvalidSignatureLength {
                            got: input.signature.len(),
                            expected: ml_dsa_65::SIG_LEN,
                        }
                        .into());
                    }
                }
                for (input, (_, utxo)) in tx.inputs.iter().zip(resolved_inputs.iter()) {
                    validate_spend(utxo, input, &signing_digest, block.header.height)?;
                }

                // Consume spent UTXOs (record for undo).
                for (outpoint_key, utxo) in &resolved_inputs {
                    utxos.remove(outpoint_key)?;
                    addr_utxos.remove(utxo.address.as_str(), outpoint_key)?;
                    spent_utxos.push((OutPoint::from_bytes(outpoint_key), utxo.clone()));
                }

                // Insert newly created outputs (record for undo).
                let txid = tx.txid();
                for (idx, out) in tx.outputs.iter().enumerate() {
                    let vout = u32::try_from(idx).map_err(|_| ConsensusError::Overflow)?;
                    let outpoint_key = OutPoint { txid, vout }.to_bytes();
                    let encoded = serde_json::to_vec(out)?;
                    utxos.insert(&outpoint_key, encoded.as_slice())?;
                    addr_utxos.insert(out.address.as_str(), &outpoint_key)?;
                    added_outpoints.push(OutPoint { txid, vout });
                }

                let fee = input_sum - output_sum;
                total_fees = total_fees
                    .checked_add(fee)
                    .ok_or(ConsensusError::Overflow)?;
            }

            // 3a. Coinbase may claim at most the scheduled subsidy plus fees (genesis premine exempt)
            if block.header.height > 0 {
                let max_coinbase = block_subsidy(block.header.height)
                    .checked_add(total_fees)
                    .ok_or(ConsensusError::Overflow)?;
                if coinbase_output_sum > max_coinbase {
                    return Err(ConsensusError::CoinbaseTooLarge {
                        max: max_coinbase,
                        got: coinbase_output_sum,
                    }
                    .into());
                }
            }

            // 3b. Enforce 21M hard cap on net newly minted coins and insert coinbase outputs
            let newly_minted = coinbase_output_sum.saturating_sub(total_fees);
            let new_total_minted = total_minted
                .checked_add(newly_minted)
                .ok_or(ConsensusError::Overflow)?;
            if new_total_minted > MAX_SUPPLY_UNITS {
                return Err(ConsensusError::SupplyCapExceeded.into());
            }

            let coinbase_txid = coinbase.coinbase_txid(block.header.height);
            for (idx, out) in coinbase.outputs.iter().enumerate() {
                let vout = u32::try_from(idx).map_err(|_| ConsensusError::Overflow)?;
                let outpoint_key = OutPoint {
                    txid: coinbase_txid,
                    vout,
                }
                .to_bytes();
                // Non-genesis coinbase outputs mature after COINBASE_MATURITY blocks: reuse the
                // consensus `unlock_height` lock so spends, balances and wallets all agree.
                let mut stored = out.clone();
                if block.header.height > 0 {
                    let mature_at = block
                        .header
                        .height
                        .checked_add(COINBASE_MATURITY)
                        .ok_or(ConsensusError::Overflow)?;
                    stored.unlock_height = stored.unlock_height.max(mature_at);
                }
                let encoded = serde_json::to_vec(&stored)?;
                utxos.insert(&outpoint_key, encoded.as_slice())?;
                addr_utxos.insert(out.address.as_str(), &outpoint_key)?;
                added_outpoints.push(OutPoint { txid: coinbase_txid, vout });
            }

            // 4. Persist block and chain metadata, plus undo data and cumulative work
            // for reorg/rollback support.
            let block_hash = block.hash();
            let block_bytes = serde_json::to_vec(block)?;
            blocks.insert(block.header.height, block_bytes.as_slice())?;
            blocks_by_hash.insert(&block_hash, block_bytes.as_slice())?;
            hash_idx.insert(&block_hash, block.header.height)?;

            // Record undo data so this block can be rolled back during a reorg.
            let prev_tip = current_tip.unwrap_or(ChainTip {
                height: 0,
                hash: [0u8; 32],
            });
            let undo = UndoData {
                spent_utxos,
                added_outpoints,
                prev_tip,
                prev_total_minted: total_minted,
            };
            let undo_bytes = serde_json::to_vec(&undo)?;
            block_undo.insert(&block_hash, undo_bytes.as_slice())?;

            // Cumulative work: parent work + this block's work (genesis has no parent).
            let parent_work: u128 = if block.header.height == 0 {
                0
            } else {
                read_block_work(&block_work, &block.header.prev_hash)?.unwrap_or(0)
            };
            let this_work = compute_block_work(&block.header.target);
            let cumulative = parent_work
                .checked_add(this_work)
                .ok_or(ConsensusError::Overflow)?;
            let work_bytes = cumulative.to_le_bytes().to_vec();
            block_work.insert(&block_hash, work_bytes.as_slice())?;

            // Track the best-chain tip by cumulative work for fork choice.
            let best_work: u128 = match meta.get(META_BEST_TIP_WORK)? {
                Some(guard) => {
                    let bytes = guard.value();
                    let arr: [u8; 16] = bytes
                        .try_into()
                        .map_err(|_| StorageError::CorruptedMetadata(META_BEST_TIP_WORK))?;
                    u128::from_le_bytes(arr)
                }
                None => 0,
            };
            if cumulative > best_work {
                meta.insert(META_BEST_TIP_HASH, block_hash.as_slice())?;
                meta.insert(META_BEST_TIP_WORK, cumulative.to_le_bytes().as_slice())?;
            }

            meta.insert(META_TIP_HEIGHT, block.header.height.to_le_bytes().as_slice())?;
            meta.insert(META_TIP_HASH, block_hash.as_slice())?;
            meta.insert(META_TOTAL_MINTED, new_total_minted.to_le_bytes().as_slice())?;
        }
        write_txn.commit()?;

        Ok(())
    }
}

/// What the next block must satisfy, derived from the current tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextBlockRequirements {
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub parent_timestamp: u64,
    pub parent_target: Target,
    /// Smallest valid timestamp (`median-time-past + 1`).
    pub min_timestamp: u64,
}

impl NextBlockRequirements {
    /// Exact difficulty target a block with `timestamp` must carry.
    pub fn target_for(&self, timestamp: u64) -> Target {
        next_target(&self.parent_target, self.parent_timestamp, timestamp)
    }
}

impl ChainStorage {
    /// Requirements for the block following the current tip (`None` before genesis).
    pub fn next_block_requirements(&self) -> Result<Option<NextBlockRequirements>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(CHAIN_META)?;
        let Some(tip) = read_tip_from_meta(&meta)? else {
            return Ok(None);
        };
        let blocks = read_txn.open_table(BLOCKS_BY_HEIGHT)?;
        let (parent, mtp) = parent_and_mtp(&blocks, tip.height)?;
        Ok(Some(NextBlockRequirements {
            height: tip.height.checked_add(1).ok_or(ConsensusError::Overflow)?,
            prev_hash: tip.hash,
            parent_timestamp: parent.timestamp,
            parent_target: parent.target,
            min_timestamp: mtp.saturating_add(1),
        }))
    }

    /// Fetch a persisted block directly by its hash (not via the height index).
    pub fn get_block_by_hash_direct(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<Block>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let blocks = read_txn.open_table(BLOCKS_BY_HASH)?;
        match blocks.get(hash)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(bytes.value())?)),
            None => Ok(None),
        }
    }

    /// Retrieve the undo data for a block, if stored.
    pub fn get_block_undo(&self, hash: &[u8; 32]) -> Result<Option<UndoData>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let undo = read_txn.open_table(BLOCK_UNDO)?;
        match undo.get(hash)? {
            Some(bytes) => Ok(Some(serde_json::from_slice(bytes.value())?)),
            None => Ok(None),
        }
    }

    /// Retrieve the cumulative work for a block, if stored.
    pub fn get_block_work(&self, hash: &[u8; 32]) -> Result<Option<u128>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let work = read_txn.open_table(BLOCK_WORK)?;
        read_block_work(&work, hash)
    }

    /// Return the best-chain tip (highest cumulative work), or `None` if no blocks are stored.
    pub fn get_best_tip(&self) -> Result<Option<ChainTip>, StorageError> {
        let read_txn = self.db.begin_read()?;
        let meta = read_txn.open_table(CHAIN_META)?;
        let Some(hash_guard) = meta.get(META_BEST_TIP_HASH)? else {
            return Ok(None);
        };
        let hash: [u8; 32] = hash_guard
            .value()
            .try_into()
            .map_err(|_| StorageError::CorruptedMetadata(META_BEST_TIP_HASH))?;
        let block = self
            .get_block_by_hash_direct(&hash)?
            .ok_or_else(|| StorageError::BlockNotFound(hash))?;
        Ok(Some(ChainTip {
            height: block.header.height,
            hash,
        }))
    }

    /// Store a block without validating it against the current tip or applying it to the
    /// UTXO set. Used for side-chain blocks received before a reorg activates them.
    /// Computes and stores cumulative work; updates the best-chain tip if this block wins.
    ///
    /// Before writing anything to disk, performs full header validation (Bug 2 fix):
    ///   - parent block must already be known
    ///   - `height == parent.height + 1`
    ///   - header target equals the consensus-required EMA target for the parent
    ///   - `pow_hash <= target` (sufficient proof of work)
    ///   - timestamp within bounds (MTP + now+300 s future bound)
    ///
    /// Also rejects empty blocks (Bug 1 fix) before any indexing.
    ///
    /// After writing, enforces the side-chain block cap: prunes the oldest unconnected
    /// blocks beyond `MAX_UNCONNECTED_BLOCKS` to prevent disk-fill attacks.
    pub fn store_unvalidated_block(&self, block: &Block) -> Result<[u8; 32], StorageError> {
        let block_hash = block.hash();

        // Bug 1 fix: reject empty blocks before any indexing (panics on transactions[0]).
        if block.transactions.is_empty() {
            return Err(StorageError::EmptyBlock);
        }

        // Cheap structural validation only.
        let expected_merkle = compute_merkle_root(&block.transactions);
        if block.header.merkle_root != expected_merkle {
            return Err(StorageError::InvalidMerkleRoot);
        }
        let coinbase = &block.transactions[0];
        if !coinbase.inputs.is_empty() || coinbase.outputs.is_empty() {
            return Err(StorageError::InvalidCoinbase);
        }

        // Bug 2 fix: full header/PoW validation BEFORE any disk write.
        // All reads below use read transactions; no writes happen until all checks pass.
        if block.header.height > 0 {
            // 1. Parent must already be known. Use `get_block_by_hash_direct` (reads
            // directly from `BLOCKS_BY_HASH`) so that blocks previously stored via
            // `store_unvalidated_block` are findable as parents — they may not be in
            // `BLOCK_HASH_TO_HEIGHT`/`BLOCKS_BY_HEIGHT` if they are side-chain blocks.
            let parent = self
                .get_block_by_hash_direct(&block.header.prev_hash)?
                .ok_or_else(|| StorageError::BlockNotFound(block.header.prev_hash))?;

            // 2. height must equal parent.height + 1.
            if block.header.height != parent.header.height + 1 {
                return Err(StorageError::UnexpectedBlockHeight {
                    expected: parent.header.height + 1,
                    got: block.header.height,
                });
            }

            // 3. Target must equal the expected EMA target for the parent.
            let expected_target =
                next_target(&parent.header.target, parent.header.timestamp, block.header.timestamp);
            if block.header.target != expected_target {
                return Err(StorageError::InvalidDifficultyTarget);
            }

            // 4. Proof of work must meet the target.
            if !meets_target(&block.header.pow_hash(), &block.header.target) {
                return Err(StorageError::InsufficientProofOfWork);
            }

            // 5. Timestamp bounds: MTP and now+300 s future bound.
            let now = unix_now();
            let max_allowed = now.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS);
            if block.header.timestamp > max_allowed {
                return Err(StorageError::TimestampTooFarInFuture {
                    timestamp: block.header.timestamp,
                    max_allowed,
                });
            }
            let mtp = self.mtp_from_hash(&block.header.prev_hash)?;
            if block.header.timestamp <= mtp {
                return Err(StorageError::TimestampNotAfterMedian {
                    timestamp: block.header.timestamp,
                    median_time_past: mtp,
                });
            }
        }

        let write_txn = self.db.begin_write()?;
        {
            let mut blocks_by_hash = write_txn.open_table(BLOCKS_BY_HASH)?;
            let mut block_work = write_txn.open_table(BLOCK_WORK)?;
            let mut meta = write_txn.open_table(CHAIN_META)?;
            let mut unconnected = write_txn.open_table(UNCONNECTED_BLOCKS)?;

            let block_bytes = serde_json::to_vec(block)?;
            blocks_by_hash.insert(&block_hash, block_bytes.as_slice())?;

            // Cumulative work.
            let parent_work: u128 = if block.header.height == 0 {
                0
            } else {
                read_block_work(&block_work, &block.header.prev_hash)?
                    .ok_or_else(|| StorageError::BlockNotFound(block.header.prev_hash))?
            };
            let this_work = compute_block_work(&block.header.target);
            let cumulative = parent_work
                .checked_add(this_work)
                .ok_or(ConsensusError::Overflow)?;
            block_work
                .insert(&block_hash, cumulative.to_le_bytes().as_slice())?;

            // Track side-chain / unconnected blocks for the disk-fill cap.
            // A block extending the current tip is on the main chain; everything else
            // is unconnected/side-chain and counts toward the cap.
            let current_tip = read_tip_from_meta(&meta)?;
            let extends_tip = current_tip.as_ref().is_some_and(|t| {
                block.header.height == t.height + 1 && block.header.prev_hash == t.hash
            });
            if !extends_tip {
                unconnected.insert(&block_hash, block.header.height)?;
            }

            // Update best-chain tip.
            let best_work: u128 = match meta.get(META_BEST_TIP_WORK)? {
                Some(guard) => {
                    let bytes = guard.value();
                    let arr: [u8; 16] = bytes
                        .try_into()
                        .map_err(|_| StorageError::CorruptedMetadata(META_BEST_TIP_WORK))?;
                    u128::from_le_bytes(arr)
                }
                None => 0,
            };
            if cumulative > best_work {
                meta.insert(META_BEST_TIP_HASH, block_hash.as_slice())?;
                meta.insert(META_BEST_TIP_WORK, cumulative.to_le_bytes().as_slice())?;
            }
        }
        write_txn.commit()?;

        // Enforce the side-chain block cap: prune oldest unconnected blocks.
        self.enforce_unconnected_block_cap()?;

        Ok(block_hash)
    }

    /// Computes the median-time-past of the block at `height` and its ancestors,
    /// walking backwards up to `MTP_WINDOW` blocks. Used for timestamp validation
    /// in `store_unvalidated_block` before any disk write.
    /// Computes the median-time-past of the block at `start_hash` and its ancestors,
    /// walking backwards up to `MTP_WINDOW` blocks via `prev_hash` links. Uses
    /// `BLOCKS_BY_HASH` so side-chain blocks (stored via `store_unvalidated_block`)
    /// are findable even though they are not indexed in `BLOCKS_BY_HEIGHT`.
    fn mtp_from_hash(&self, start_hash: &[u8; 32]) -> Result<u64, StorageError> {
        let read_txn = self.db.begin_read()?;
        let blocks_by_hash = read_txn.open_table(BLOCKS_BY_HASH)?;
        let mut timestamps = Vec::with_capacity(MTP_WINDOW);
        let mut cur_hash = *start_hash;
        loop {
            let block = blocks_by_hash
                .get(&cur_hash)?
                .ok_or(StorageError::CorruptedMetadata("blocks_by_hash"))?;
            let block: Block = serde_json::from_slice(block.value())?;
            timestamps.push(block.header.timestamp);
            if timestamps.len() >= MTP_WINDOW || block.header.height == 0 {
                break;
            }
            cur_hash = block.header.prev_hash;
        }
        drop(read_txn);
        Ok(median_time_past(&timestamps))
    }

    /// Enforces the side-chain block cap: if the number of unconnected (non-best-chain)
    /// blocks exceeds `MAX_UNCONNECTED_BLOCKS`, prunes the oldest (lowest height) ones.
    /// Blocks that are ancestors of the current best tip are never pruned.
    fn enforce_unconnected_block_cap(&self) -> Result<(), StorageError> {
        let read_txn = self.db.begin_read()?;
        {
            let unconnected = read_txn.open_table(UNCONNECTED_BLOCKS)?;
            let blocks_by_hash = read_txn.open_table(BLOCKS_BY_HASH)?;

            let count: usize = unconnected.iter()?.count();
            if count <= MAX_UNCONNECTED_BLOCKS {
                return Ok(());
            }

            // Build the set of block hashes on the current best chain (never prune these).
            let best_tip = self.get_best_tip()?;
            let mut best_chain_hashes: HashSet<[u8; 32]> = HashSet::new();
            if let Some(tip) = &best_tip {
                let mut hash = tip.hash;
                loop {
                    best_chain_hashes.insert(hash);
                    let block = blocks_by_hash.get(&hash)?.ok_or_else(|| {
                        StorageError::CorruptedMetadata("blocks_by_hash")
                    })?;
                    let block: Block = serde_json::from_slice(block.value())?;
                    if block.header.height == 0 {
                        break;
                    }
                    hash = block.header.prev_hash;
                }
            }

            // Collect unconnected block entries, sorted by height ascending (oldest first).
            let mut entries: Vec<([u8; 32], u64)> = Vec::new();
            for entry in unconnected.iter()? {
                let (hash_guard, height_guard) = entry?;
                entries.push((*hash_guard.value(), height_guard.value()));
            }
            entries.sort_by_key(|e| e.1);

            let to_remove = count - MAX_UNCONNECTED_BLOCKS;
            drop(read_txn);

            let write_txn = self.db.begin_write()?;
            {
                let mut unconnected = write_txn.open_table(UNCONNECTED_BLOCKS)?;
                let mut blocks_by_hash = write_txn.open_table(BLOCKS_BY_HASH)?;
                let mut block_work = write_txn.open_table(BLOCK_WORK)?;
                let mut removed = 0usize;
                for (hash, _height) in entries.into_iter() {
                    if removed >= to_remove {
                        break;
                    }
                    if best_chain_hashes.contains(&hash) {
                        continue;
                    }
                    let _ = unconnected.remove(&hash)?;
                    let _ = blocks_by_hash.remove(&hash)?;
                    let _ = block_work.remove(&hash)?;
                    removed += 1;
                }
            }
            write_txn.commit()?;
        }
        Ok(())
    }

    /// Roll back the current tip block, restoring the UTXO set, address index, and chain
    /// metadata to the state before that block was applied. The block must be the current tip.
    pub fn rollback_block(&self, block_hash: &[u8; 32]) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut meta = write_txn.open_table(CHAIN_META)?;
            let mut utxos = write_txn.open_table(UTXOS)?;
            let mut addr_utxos = write_txn.open_multimap_table(ADDRESS_UTXOS)?;
            let mut blocks = write_txn.open_table(BLOCKS_BY_HEIGHT)?;
            let mut hash_idx = write_txn.open_table(BLOCK_HASH_TO_HEIGHT)?;
            let block_undo = write_txn.open_table(BLOCK_UNDO)?;

            // The block being rolled back must be the current tip.
            let current_tip = read_tip_from_meta(&meta)?;
            let Some(tip) = current_tip else {
                return Err(StorageError::BlockNotFound(*block_hash));
            };
            if tip.hash != *block_hash {
                return Err(StorageError::BlockNotFound(*block_hash));
            }

            // Remove height-index entries for the rolled-back block so
            // get_block_by_height / block_hash_to_height no longer resolve it.
            blocks.remove(tip.height)?;
            hash_idx.remove(block_hash)?;

            // Load undo data for this block.
            let undo_guard = block_undo
                .get(block_hash)?
                .ok_or_else(|| StorageError::BlockNotFound(*block_hash))?;
            let undo: UndoData = serde_json::from_slice(undo_guard.value())?;

            // Restore spent UTXOs (put them back into utxos + address_utxos).
            for (outpoint, output) in &undo.spent_utxos {
                let key = outpoint.to_bytes();
                let encoded = serde_json::to_vec(output)?;
                utxos.insert(&key, encoded.as_slice())?;
                addr_utxos.insert(output.address.as_str(), &key)?;
            }

            // Remove outpoints added by this block (from utxos + address_utxos).
            // Read the output into an owned value first so the immutable borrow is dropped
            // before the mutable remove.
            for outpoint in &undo.added_outpoints {
                let key = outpoint.to_bytes();
                let output: Option<TxOutput> = match utxos.get(&key)? {
                    Some(guard) => Some(serde_json::from_slice(guard.value())?),
                    None => None,
                };
                utxos.remove(&key)?;
                if let Some(output) = output {
                    addr_utxos.remove(output.address.as_str(), &key)?;
                }
            }

            // Revert chain metadata to the pre-block state.
            meta.insert(
                META_TIP_HEIGHT,
                undo.prev_tip.height.to_le_bytes().as_slice(),
            )?;
            meta.insert(META_TIP_HASH, undo.prev_tip.hash.as_slice())?;
            meta.insert(
                META_TOTAL_MINTED,
                undo.prev_total_minted.to_le_bytes().as_slice(),
            )?;
        }
        write_txn.commit()?;

        Ok(())
    }

    /// Remove `block_hash` from the cumulative-work index so it can never again be
    /// selected as the best-chain tip, then recompute the best tip from the remaining
    /// valid blocks. Used when a candidate stored via `store_unvalidated_block` fails
    /// consensus validation during a reorg, so `META_BEST_TIP_HASH` /
    /// `META_BEST_TIP_WORK` never point at an invalid block.
    fn demote_best_tip_candidate(&self, block_hash: &[u8; 32]) -> Result<(), StorageError> {
        let write_txn = self.db.begin_write()?;
        {
            let mut block_work = write_txn.open_table(BLOCK_WORK)?;
            let mut blocks_by_hash = write_txn.open_table(BLOCKS_BY_HASH)?;
            let mut meta = write_txn.open_table(CHAIN_META)?;
            let _ = block_work.remove(block_hash)?;
            let _ = blocks_by_hash.remove(block_hash)?;
            Self::recompute_best_tip(&mut block_work, &mut blocks_by_hash, &mut meta)?;
        }
        write_txn.commit()?;
        Ok(())
    }

    /// Recompute `META_BEST_TIP_HASH` / `META_BEST_TIP_WORK` from the remaining
    /// cumulative-work entries, considering only entries whose block data still
    /// exists (i.e. valid blocks). Clears the best-tip meta when no valid block
    /// remains.
    fn recompute_best_tip(
        block_work: &mut Table<'_, &[u8; 32], &[u8]>,
        blocks_by_hash: &mut Table<'_, &[u8; 32], &[u8]>,
        meta: &mut Table<'_, &str, &[u8]>,
    ) -> Result<(), StorageError> {
        let mut best_work: u128 = 0;
        let mut best_hash: Option<[u8; 32]> = None;
        for entry in block_work.iter()? {
            let (hash_guard, work_guard) = entry?;
            let hash = *hash_guard.value();
            if blocks_by_hash.get(&hash)?.is_none() {
                continue;
            }
            let work = u128::from_le_bytes(
                work_guard
                    .value()
                    .try_into()
                    .map_err(|_| StorageError::CorruptedMetadata("block_work"))?,
            );
            if work > best_work {
                best_work = work;
                best_hash = Some(hash);
            }
        }
        match best_hash {
            Some(hash) => {
                meta.insert(META_BEST_TIP_HASH, hash.as_slice())?;
                meta.insert(META_BEST_TIP_WORK, best_work.to_le_bytes().as_slice())?;
            }
            None => {
                let _ = meta.remove(META_BEST_TIP_HASH)?;
                let _ = meta.remove(META_BEST_TIP_WORK)?;
            }
        }
        Ok(())
    }

    /// Reorganize the chain to `new_tip_hash`: roll back blocks from the current tip down to
    /// (but not including) the common ancestor, then apply blocks from the common ancestor
    /// down to `new_tip_hash`. Returns a `ChainReorg` describing the change, or `Ok(None)` if
    /// `new_tip_hash` is already the current tip.
    ///
    /// All changes are atomic within a single redb write transaction per rolled-back/applied
    /// block, so a crash mid-reorg leaves either the old tip or a fully-applied new tip — never
    /// a half-applied branch.
    pub fn reorganize_to(&self, new_tip_hash: &[u8; 32]) -> Result<Option<ChainReorg>, StorageError> {
        let current_tip = self.tip()?;
        let Some(current) = current_tip else {
            // No current tip (empty node): apply all blocks from genesis (height 0)
            // up to new_tip_hash in height order. This handles the case where an
            // empty node receives Block 0 via P2P and then subsequent blocks.
            let mut path: Vec<[u8; 32]> = Vec::new();
            let mut hash = *new_tip_hash;
            loop {
                let block = self
                    .get_block_by_hash_direct(&hash)?
                    .ok_or_else(|| StorageError::BlockNotFound(hash))?;
                path.push(hash);
                if block.header.height == 0 {
                    break;
                }
                hash = block.header.prev_hash;
            }
            path.reverse(); // genesis first, then ascending height
            let mut applied_blocks: Vec<[u8; 32]> = Vec::new();
            for hash in &path {
                let block = self
                    .get_block_by_hash_direct(hash)?
                    .ok_or_else(|| StorageError::BlockNotFound(*hash))?;
                match self.apply_block_at(&block, block.header.timestamp) {
                    Ok(()) => applied_blocks.push(*hash),
                    Err(e) => {
                        // The candidate block failed consensus validation. Demote it so it
                        // can never be selected as the best-chain tip, and recompute the
                        // best tip from the remaining valid blocks.
                        self.demote_best_tip_candidate(hash)?;
                        return Err(e);
                    }
                }
            }
            let new_tip = self.tip()?;
            return Ok(Some(ChainReorg {
                old_tip: None,
                new_tip,
                undone_blocks: Vec::new(),
                applied_blocks,
            }));
        };
        if current.hash == *new_tip_hash {
            return Ok(None);
        }

        // Build the current branch path: tip -> ... -> genesis (inclusive).
        let mut current_path: Vec<[u8; 32]> = Vec::new();
        let mut cur_hash = current.hash;
        loop {
            current_path.push(cur_hash);
            let block = self
                .get_block_by_hash_direct(&cur_hash)?
                .ok_or_else(|| StorageError::BlockNotFound(cur_hash))?;
            if block.header.height == 0 {
                break;
            }
            cur_hash = block.header.prev_hash;
        }
        let mut new_hash = *new_tip_hash;
        let mut common_index: Option<usize> = None;
        let mut new_path: Vec<[u8; 32]> = Vec::new();
        loop {
            if let Some(idx) = current_path.iter().position(|h| *h == new_hash) {
                common_index = Some(idx);
                break;
            }
            let block = self
                .get_block_by_hash_direct(&new_hash)?
                .ok_or_else(|| StorageError::BlockNotFound(new_hash))?;
            new_path.push(new_hash);
            if block.header.height == 0 {
                // Genesis is on the current branch, so we should have matched above.
                break;
            }
            new_hash = block.header.prev_hash;
        }
        let common_idx = common_index
            .ok_or_else(|| StorageError::BlockNotFound(*new_tip_hash))?;

        let mut undone_blocks: Vec<[u8; 32]> = Vec::new();
        let mut applied_blocks: Vec<[u8; 32]> = Vec::new();

        // Roll back current branch blocks from tip down to (but not including) the common
        // ancestor: current_path[0] is the tip, current_path[common_idx] is the ancestor.
        for hash in current_path.iter().take(common_idx) {
            self.rollback_block(hash)?;
            undone_blocks.push(*hash);
        }

        // Apply new branch blocks from the common ancestor's child down to new tip.
        // `new_path` is [new_tip, ..., child_of_common]; reverse for application order.
        new_path.reverse();
        for hash in &new_path {
            let block = self
                .get_block_by_hash_direct(hash)?
                .ok_or_else(|| StorageError::BlockNotFound(*hash))?;
            // Use the block's own timestamp as the validator clock so replaying valid
            // blocks onto a branch cannot be falsely rejected as "too far in the future"
            // by a stale wall-clock `unix_now()`. MTP and all other consensus checks
            // remain intact.
            match self.apply_block_at(&block, block.header.timestamp) {
                Ok(()) => applied_blocks.push(*hash),
                Err(e) => {
                    // The candidate block failed consensus validation. Demote it so it can
                    // never be selected as the best-chain tip, and recompute the best tip
                    // from the remaining valid blocks.
                    self.demote_best_tip_candidate(hash)?;
                    return Err(e);
                }
            }
        }

        let old_tip = Some(ChainTip {
            height: current.height,
            hash: current.hash,
        });
        let new_tip = self.tip()?;
        Ok(Some(ChainReorg {
            old_tip,
            new_tip,
            undone_blocks,
            applied_blocks,
        }))
    }

    /// Activate the best chain: if the best-chain tip (highest cumulative work) differs from
    /// the current tip, reorganize to it. Returns `Some(ChainReorg)` if a reorg occurred,
    /// or `Ok(None)` if the current tip is already the best.
    pub fn activate_best_chain(&self) -> Result<Option<ChainReorg>, StorageError> {
        let best_tip = self.get_best_tip()?;
        let Some(best) = best_tip else {
            return Ok(None);
        };
        let current = self.tip()?;
        match current {
            Some(tip) if tip.hash == best.hash => Ok(None),
            _ => self.reorganize_to(&best.hash),
        }
    }
}

/// Current wall-clock seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Loads the tip header and the median-time-past of up to `MTP_WINDOW` blocks ending at the tip.
fn parent_and_mtp<T: ReadableTable<u64, &'static [u8]>>(
    blocks: &T,
    tip_height: u64,
) -> Result<(BlockHeader, u64), StorageError> {
    let mut timestamps = Vec::with_capacity(MTP_WINDOW);
    let mut parent: Option<BlockHeader> = None;
    let mut h = tip_height;
    loop {
        let guard = blocks
            .get(h)?
            .ok_or(StorageError::CorruptedMetadata("blocks_by_height"))?;
        let block: Block = serde_json::from_slice(guard.value())?;
        timestamps.push(block.header.timestamp);
        if parent.is_none() {
            parent = Some(block.header);
        }
        if timestamps.len() >= MTP_WINDOW || h == 0 {
            break;
        }
        h -= 1;
    }
    let parent = parent.ok_or(StorageError::CorruptedMetadata("blocks_by_height"))?;
    Ok((parent, median_time_past(&timestamps)))
}

fn read_u64_meta<T: ReadableTable<&'static str, &'static [u8]>>(
    meta: &T,
    key: &'static str,
) -> Result<Option<u64>, StorageError> {
    match meta.get(key)? {
        Some(guard) => {
            let bytes = guard.value();
            let arr: [u8; 8] = bytes
                .try_into()
                .map_err(|_| StorageError::CorruptedMetadata(key))?;
            Ok(Some(u64::from_le_bytes(arr)))
        }
        None => Ok(None),
    }
}

fn read_tip_from_meta<T: ReadableTable<&'static str, &'static [u8]>>(
    meta: &T,
) -> Result<Option<ChainTip>, StorageError> {
    let Some(height) = read_u64_meta(meta, META_TIP_HEIGHT)? else {
        return Ok(None);
    };
    let hash_guard = meta
        .get(META_TIP_HASH)?
        .ok_or(StorageError::CorruptedMetadata(META_TIP_HASH))?;
    let hash: [u8; 32] = hash_guard
        .value()
        .try_into()
        .map_err(|_| StorageError::CorruptedMetadata(META_TIP_HASH))?;
    Ok(Some(ChainTip { height, hash }))
}

/// Approximate proof-of-work for a single block: `u128::MAX / (target_hi + 1)`,
/// where `target_hi` is the most significant 128 bits of the 256-bit target.
/// Lower target => higher work, monotonic for cumulative fork-choice comparison.
fn compute_block_work(target: &crate::pow::Target) -> u128 {
    let target_hi = u128::from_be_bytes([
        target[0], target[1], target[2], target[3], target[4], target[5], target[6], target[7],
        target[8], target[9], target[10], target[11], target[12], target[13], target[14],
        target[15],
    ]);
    let denom = target_hi.checked_add(1).unwrap_or(1);
    u128::MAX / denom
}

/// Read cumulative work stored for a block hash.
fn read_block_work<T: ReadableTable<&'static [u8; 32], &'static [u8]>>(
    table: &T,
    hash: &[u8; 32],
) -> Result<Option<u128>, StorageError> {
    match table.get(hash)? {
        Some(guard) => {
            let bytes = guard.value();
            let arr: [u8; 16] = bytes
                .try_into()
                .map_err(|_| StorageError::CorruptedMetadata("block_work"))?;
            Ok(Some(u128::from_le_bytes(arr)))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pow::{grind_nonce, next_target, DEVNET_GENESIS_TARGET};
    use crate::{
        build_genesis_founder_outputs, Transaction, TxInput, BLOCKS_PER_MONTH, COIN_UNIT,
        FOUNDER_GENESIS_UNLOCKED_UNITS, FOUNDER_VESTED_TOTAL_UNITS, FOUNDER_WALLET_COUNT,
    };
    use fips204::ml_dsa_65;
    use fips204::traits::{SerDes, Signer};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDb {
        dir: PathBuf,
        path: PathBuf,
    }

    impl TempDb {
        fn new(name: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "qtmc_test_{}_{}_{}",
                name,
                std::process::id(),
                seq
            ));
            let path = dir.join("chain.redb");
            Self { dir, path }
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn sign_tx(
        chain_id: [u8; 32],
        inputs: Vec<(OutPoint, &[u8], &ml_dsa_65::PrivateKey)>,
        outputs: Vec<TxOutput>,
    ) -> Transaction {
        let tx_inputs = inputs
            .iter()
            .map(|(prev_out, pk_bytes, _)| TxInput {
                prev_out: prev_out.clone(),
                public_key: pk_bytes.to_vec(),
                signature: Vec::new(),
            })
            .collect();

        let mut tx = Transaction {
            version: 1,
            chain_id,
            inputs: tx_inputs,
            outputs,
        };
        let digest = tx.signing_digest();
        for (i, (_, _, sk)) in inputs.iter().enumerate() {
            let sig = sk.try_sign(&digest, &[]).expect("signing succeeds");
            tx.inputs[i].signature = sig.to_vec();
        }
        tx
    }

    /// Build a block on the current tip with the exact consensus target and a ground PoW nonce.
    fn mined_block(
        storage: &ChainStorage,
        height: u64,
        prev_hash: [u8; 32],
        timestamp: u64,
        txs: Vec<Transaction>,
    ) -> Block {
        let req = storage
            .next_block_requirements()
            .expect("requirements readable")
            .expect("genesis applied");
        let mut block = Block::new(1, height, prev_hash, timestamp, req.target_for(timestamp), 0, txs);
        assert!(grind_nonce(&mut block.header, 0, 10_000_000), "devnet PoW is trivial");
        block
    }

    #[test]
    fn empty_db_has_no_tip_and_zero_balance() {
        let tmp = TempDb::new("empty");
        let storage = ChainStorage::open(&tmp.path).expect("open succeeds");

        assert_eq!(storage.tip().unwrap(), None);
        assert_eq!(storage.tip_height().unwrap(), None);
        assert_eq!(storage.total_minted_units().unwrap(), 0);
        assert_eq!(storage.get_block_by_height(0).unwrap(), None);

        let addr = derive_address(b"some-pk");
        assert_eq!(
            storage.get_balance(&addr).unwrap(),
            AddressBalance {
                spendable: 0,
                locked: 0,
                total: 0,
                current_height: None,
            }
        );
    }

    #[test]
    fn persists_genesis_and_survives_reopen() {
        let tmp = TempDb::new("genesis_reopen");
        let (pk0, _sk0) = ml_dsa_65::try_keygen().expect("keygen succeeds");
        let pk0_bytes = pk0.into_bytes();

        let mut addrs: [String; FOUNDER_WALLET_COUNT] = Default::default();
        addrs[0] = derive_address(&pk0_bytes);
        for (i, slot) in addrs.iter_mut().enumerate().skip(1) {
            *slot = derive_address(format!("founder-seed-{i}").as_bytes());
        }

        let genesis_outputs = build_genesis_founder_outputs(&addrs).expect("genesis outputs");
        let genesis_tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![],
            outputs: genesis_outputs,
        };
        let genesis_txid = genesis_tx.txid();
        let genesis = Block::new(1, 0, [0u8; 32], 1_700_000_000, DEVNET_GENESIS_TARGET, 0, vec![genesis_tx]);
        let genesis_hash = genesis.hash();

        {
            let storage = ChainStorage::open(&tmp.path).expect("open succeeds");
            storage.apply_block(&genesis).expect("genesis applies");
        }

        // Reopen from disk and verify full state persistence
        let reopened = ChainStorage::open(&tmp.path).expect("reopen succeeds");
        assert_eq!(
            reopened.tip().unwrap(),
            Some(ChainTip {
                height: 0,
                hash: genesis_hash,
            })
        );
        assert_eq!(reopened.get_block_by_height(0).unwrap(), Some(genesis.clone()));
        assert_eq!(
            reopened.get_block_by_hash(&genesis_hash).unwrap(),
            Some(genesis)
        );
        assert_eq!(reopened.total_minted_units().unwrap(), 2_100_000 * COIN_UNIT);

        let founder0_utxos = reopened.get_utxos_for_address(&addrs[0]).unwrap();
        assert_eq!(founder0_utxos.len(), 13);

        let balance = reopened.get_balance(&addrs[0]).unwrap();
        assert_eq!(
            balance,
            AddressBalance {
                spendable: FOUNDER_GENESIS_UNLOCKED_UNITS,
                locked: FOUNDER_VESTED_TOTAL_UNITS,
                total: FOUNDER_GENESIS_UNLOCKED_UNITS + FOUNDER_VESTED_TOTAL_UNITS,
                current_height: Some(0),
            }
        );

        let first_outpoint = OutPoint {
            txid: genesis_txid,
            vout: 0,
        };
        assert_eq!(
            reopened.get_utxo(&first_outpoint).unwrap().unwrap().value,
            FOUNDER_GENESIS_UNLOCKED_UNITS
        );
    }

    #[test]
    fn enforces_vesting_lock_boundary_and_atomic_rollback() {
        let tmp = TempDb::new("vesting_boundary");
        let storage = ChainStorage::open(&tmp.path).expect("open succeeds");

        let (pk_alice, sk_alice) = ml_dsa_65::try_keygen().expect("keygen alice");
        let pk_alice_bytes = pk_alice.into_bytes();
        let addr_alice = derive_address(&pk_alice_bytes);

        let (pk_bob, _) = ml_dsa_65::try_keygen().expect("keygen bob");
        let addr_bob = derive_address(&pk_bob.into_bytes());

        // Block 0 creates an unlocked UTXO and a height-2 locked UTXO, plus a month-1 founder tranche
        let genesis_tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![],
            outputs: vec![
                TxOutput {
                    value: 100 * COIN_UNIT,
                    address: addr_alice.clone(),
                    unlock_height: 0,
                },
                TxOutput {
                    value: 50 * COIN_UNIT,
                    address: addr_alice.clone(),
                    unlock_height: 2,
                },
                TxOutput {
                    value: 14_000 * COIN_UNIT,
                    address: addr_alice.clone(),
                    unlock_height: BLOCKS_PER_MONTH,
                },
            ],
        };
        let genesis_txid = genesis_tx.txid();
        let genesis = Block::new(1, 0, [0u8; 32], 1_700_000_000, DEVNET_GENESIS_TARGET, 0, vec![genesis_tx]);
        storage.apply_block(&genesis).expect("genesis applies");
        let chain_id = chain_id_from_genesis_hash(&genesis.hash());

        // Attempt at block height 1 (unlock_height - 1) to spend vout 1 (unlock_height = 2) -> MUST FAIL
        let locked_outpoint = OutPoint {
            txid: genesis_txid,
            vout: 1,
        };
        let early_spend = sign_tx(
            chain_id,
            vec![(locked_outpoint.clone(), &pk_alice_bytes, &sk_alice)],
            vec![TxOutput {
                value: 50 * COIN_UNIT,
                address: addr_bob.clone(),
                unlock_height: 0,
            }],
        );
        let invalid_b1 = mined_block(&storage, 1, genesis.hash(), 1_700_000_030, vec![
                Transaction {
                    version: 1,
                    chain_id,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value: 10 * COIN_UNIT,
                        address: addr_bob.clone(),
                        unlock_height: 0,
                    }],
                },
                early_spend,
            ],
        );
        let err = storage.apply_block(&invalid_b1).unwrap_err();
        assert!(matches!(
            err,
            StorageError::Consensus(ConsensusError::UtxoLocked {
                unlock_height: 2,
                current_height: 1,
            })
        ));
        // Tip and UTXOs must be unchanged after failed block
        assert_eq!(storage.tip_height().unwrap(), Some(0));
        assert!(storage.get_utxo(&locked_outpoint).unwrap().is_some());

        // Also confirm founder 86,400-locked tranche is rejected at block height 1
        let month1_outpoint = OutPoint {
            txid: genesis_txid,
            vout: 2,
        };
        let early_founder_spend = sign_tx(
            chain_id,
            vec![(month1_outpoint.clone(), &pk_alice_bytes, &sk_alice)],
            vec![TxOutput {
                value: 14_000 * COIN_UNIT,
                address: addr_bob.clone(),
                unlock_height: 0,
            }],
        );
        let invalid_month1 = mined_block(&storage, 1, genesis.hash(), 1_700_000_030, vec![
                Transaction {
                    version: 1,
                    chain_id,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value: 10 * COIN_UNIT,
                        address: addr_bob.clone(),
                        unlock_height: 0,
                    }],
                },
                early_founder_spend,
            ],
        );
        let err = storage.apply_block(&invalid_month1).unwrap_err();
        assert!(matches!(
            err,
            StorageError::Consensus(ConsensusError::UtxoLocked {
                unlock_height: BLOCKS_PER_MONTH,
                current_height: 1,
            })
        ));

        // Valid Block 1: spend unlocked vout 0 (100 coins -> 99 to Bob, 1 fee)
        let unlocked_outpoint = OutPoint {
            txid: genesis_txid,
            vout: 0,
        };
        let valid_spend_1 = sign_tx(
            chain_id,
            vec![(unlocked_outpoint.clone(), &pk_alice_bytes, &sk_alice)],
            vec![TxOutput {
                value: 99 * COIN_UNIT,
                address: addr_bob.clone(),
                unlock_height: 0,
            }],
        );
        let block1 = mined_block(&storage, 1, genesis.hash(), 1_700_000_030, vec![
                Transaction {
                    version: 1,
                    chain_id,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value: block_subsidy(1) + COIN_UNIT, // subsidy + 1 coin fee
                        address: addr_bob.clone(),
                        unlock_height: 0,
                    }],
                },
                valid_spend_1,
            ],
        );
        storage.apply_block(&block1).expect("block 1 applies");
        assert!(storage.get_utxo(&unlocked_outpoint).unwrap().is_none());

        // Block 2 (exact unlock_height = 2): spending vout 1 MUST SUCCEED
        let unlock_spend = sign_tx(
            chain_id,
            vec![(locked_outpoint.clone(), &pk_alice_bytes, &sk_alice)],
            vec![TxOutput {
                value: 50 * COIN_UNIT,
                address: addr_bob.clone(),
                unlock_height: 0,
            }],
        );
        let block2 = mined_block(&storage, 2, block1.hash(), 1_700_000_060, vec![
                Transaction {
                    version: 1,
                    chain_id,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value: block_subsidy(2),
                        address: addr_bob.clone(),
                        unlock_height: 0,
                    }],
                },
                unlock_spend,
            ],
        );
        storage.apply_block(&block2).expect("block 2 applies at exact unlock_height");
        assert_eq!(storage.tip_height().unwrap(), Some(2));
        assert!(storage.get_utxo(&locked_outpoint).unwrap().is_none());
        assert_eq!(storage.get_utxos_for_address(&addr_alice).unwrap().len(), 1);
        assert_eq!(
            storage.get_balance(&addr_alice).unwrap(),
            AddressBalance {
                spendable: 0,
                locked: 14_000 * COIN_UNIT,
                total: 14_000 * COIN_UNIT,
                current_height: Some(2),
            }
        );
        assert_eq!(
            storage.get_balance(&addr_bob).unwrap().spendable,
            (99 + 50) * COIN_UNIT, // coinbase rewards (subsidy + fee) are immature
        );
        // Net minted: 150 + 14_000 (genesis) + 10 (b1, excluding 1 fee) + 10 (b2) = 14_170
        assert_eq!(storage.total_minted_units().unwrap(), 14_150 * COIN_UNIT + block_subsidy(1) + block_subsidy(2));
    }

    #[test]
    fn rejects_double_spend_inflation_supply_cap_and_bad_headers() {
        let tmp = TempDb::new("validation_guards");
        let storage = ChainStorage::open(&tmp.path).expect("open succeeds");

        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen");
        let pk_bytes = pk.into_bytes();
        let addr = derive_address(&pk_bytes);

        let genesis_tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: 100 * COIN_UNIT,
                address: addr.clone(),
                unlock_height: 0,
            }],
        };
        let genesis_txid = genesis_tx.txid();
        let genesis = Block::new(1, 0, [0u8; 32], 1_700_000_000, DEVNET_GENESIS_TARGET, 0, vec![genesis_tx]);
        storage.apply_block(&genesis).expect("genesis applies");
        let chain_id = chain_id_from_genesis_hash(&genesis.hash());

        let outpoint = OutPoint {
            txid: genesis_txid,
            vout: 0,
        };

        // 1. Supply cap exceeded
        let over_cap_block = mined_block(&storage, 1, genesis.hash(), 1_700_000_030, vec![Transaction {
                version: 1,
                chain_id,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value: MAX_SUPPLY_UNITS,
                    address: addr.clone(),
                    unlock_height: 0,
                }],
            }],
        );
        assert!(matches!(
            storage.apply_block(&over_cap_block).unwrap_err(),
            StorageError::Consensus(ConsensusError::CoinbaseTooLarge { .. })
        ));

        // 2. Output sum > input sum (inflation attempt)
        let inflate_tx = sign_tx(
            chain_id,
            vec![(outpoint.clone(), &pk_bytes, &sk)],
            vec![TxOutput {
                value: 101 * COIN_UNIT,
                address: addr.clone(),
                unlock_height: 0,
            }],
        );
        let inflate_block = mined_block(&storage, 1, genesis.hash(), 1_700_000_030, vec![
                Transaction {
                    version: 1,
                    chain_id,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value: COIN_UNIT,
                        address: addr.clone(),
                        unlock_height: 0,
                    }],
                },
                inflate_tx,
            ],
        );
        assert!(matches!(
            storage.apply_block(&inflate_block).unwrap_err(),
            StorageError::Consensus(ConsensusError::InsufficientInputs)
        ));

        // 3. Duplicate input in same transaction
        let dup_tx = sign_tx(
            chain_id,
            vec![
                (outpoint.clone(), &pk_bytes, &sk),
                (outpoint.clone(), &pk_bytes, &sk),
            ],
            vec![TxOutput {
                value: 100 * COIN_UNIT,
                address: addr.clone(),
                unlock_height: 0,
            }],
        );
        let dup_block = mined_block(&storage, 1, genesis.hash(), 1_700_000_030, vec![
                Transaction {
                    version: 1,
                    chain_id,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value: COIN_UNIT,
                        address: addr.clone(),
                        unlock_height: 0,
                    }],
                },
                dup_tx,
            ],
        );
        assert!(matches!(
            storage.apply_block(&dup_block).unwrap_err(),
            StorageError::Consensus(ConsensusError::DuplicateInput)
        ));

        // 4. Bad prev_hash and bad merkle root
        let mut bad_prev = mined_block(&storage, 1, [9u8; 32], 1_700_000_030, vec![Transaction {
                version: 1,
                chain_id,
                inputs: vec![],
                outputs: vec![TxOutput {
                    value: COIN_UNIT,
                    address: addr.clone(),
                    unlock_height: 0,
                }],
            }],
        );
        assert!(matches!(
            storage.apply_block(&bad_prev).unwrap_err(),
            StorageError::PrevHashMismatch
        ));
        bad_prev.header.prev_hash = genesis.hash();
        bad_prev.header.merkle_root = [7u8; 32];
        assert!(matches!(
            storage.apply_block(&bad_prev).unwrap_err(),
            StorageError::InvalidMerkleRoot
        ));

        // 5. Spend in Block 1, then attempt double-spend in Block 2
        let valid_tx = sign_tx(
            chain_id,
            vec![(outpoint.clone(), &pk_bytes, &sk)],
            vec![TxOutput {
                value: 100 * COIN_UNIT,
                address: addr.clone(),
                unlock_height: 0,
            }],
        );
        let block1 = mined_block(&storage, 1, genesis.hash(), 1_700_000_030, vec![
                Transaction {
                    version: 1,
                    chain_id,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value: COIN_UNIT,
                        address: addr.clone(),
                        unlock_height: 0,
                    }],
                },
                valid_tx,
            ],
        );
        storage.apply_block(&block1).expect("block 1 succeeds");

        let double_spend_tx = sign_tx(
            chain_id,
            vec![(outpoint.clone(), &pk_bytes, &sk)],
            vec![TxOutput {
                value: 100 * COIN_UNIT,
                address: addr.clone(),
                unlock_height: 0,
            }],
        );
        let block2 = mined_block(&storage, 2, block1.hash(), 1_700_000_060, vec![
                Transaction {
                    version: 1,
                    chain_id,
                    inputs: vec![],
                    outputs: vec![TxOutput {
                        value: COIN_UNIT,
                        address: addr,
                        unlock_height: 0,
                    }],
                },
                double_spend_tx,
            ],
        );
        assert!(matches!(
            storage.apply_block(&block2).unwrap_err(),
            StorageError::MissingUtxo(_)
        ));
        assert_eq!(storage.tip_height().unwrap(), Some(1));
    }

    // ---- Emission, timestamp, difficulty and PoW consensus tests ----

    const T0: u64 = 1_700_000_000;

    fn coinbase_to(addr: &str, value: u64, chain_id: [u8; 32]) -> Transaction {
        Transaction {
            version: 1,
            chain_id,
            inputs: vec![],
            outputs: vec![TxOutput {
                value,
                address: addr.to_string(),
                unlock_height: 0,
            }],
        }
    }

    fn simple_genesis(storage: &ChainStorage, addr: &str) -> (Block, [u8; 32]) {
        let genesis_tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: 100 * COIN_UNIT,
                address: addr.to_string(),
                unlock_height: 0,
            }],
        };
        let genesis = Block::new(
            1,
            0,
            [0u8; 32],
            T0,
            DEVNET_GENESIS_TARGET,
            0,
            vec![genesis_tx],
        );
        let chain_id = chain_id_from_genesis_hash(&genesis.hash());
        storage.apply_block_at(&genesis, T0).expect("genesis applies");
        (genesis, chain_id)
    }

    #[test]
    fn coinbase_subsidy_boundary() {
        let tmp = TempDb::new("coinbase_boundary");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);
        let max = block_subsidy(1);

        let too_much = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![coinbase_to(&addr, max + 1, chain_id)]);
        assert!(matches!(
            storage.apply_block_at(&too_much, T0 + 30).unwrap_err(),
            StorageError::Consensus(ConsensusError::CoinbaseTooLarge { max: m, got }) if m == max && got == max + 1
        ));
        assert_eq!(storage.tip_height().unwrap(), Some(0));

        // Claiming less than the full subsidy is permitted (burns the remainder).
        let under = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![coinbase_to(&addr, max - 1, chain_id)]);
        storage.apply_block_at(&under, T0 + 30).expect("under-claim is valid");
        assert_eq!(
            storage.total_minted_units().unwrap(),
            100 * COIN_UNIT + max - 1
        );
    }

    #[test]
    fn exact_subsidy_is_accepted() {
        let tmp = TempDb::new("coinbase_exact");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);
        let b1 = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        storage.apply_block_at(&b1, T0 + 30).expect("exact subsidy valid");
    }

    #[test]
    fn timestamp_must_exceed_median_time_past() {
        let tmp = TempDb::new("mtp_boundary");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (mut prev, chain_id) = simple_genesis(&storage, &addr);
        // Build blocks at T0+30*h for h = 1..=5.
        for h in 1..=5u64 {
            let ts = T0 + 30 * h;
            let b = mined_block(
                &storage,
                h,
                prev.hash(),
                ts,
                vec![coinbase_to(&addr, block_subsidy(h), chain_id)],
            );
            storage.apply_block_at(&b, ts).unwrap();
            prev = b;
        }
        // Timestamps so far: T0, +30, +60, +90, +120, +150 -> median (6 values, index 3) = T0+90.
        let req = storage.next_block_requirements().unwrap().unwrap();
        assert_eq!(req.min_timestamp, T0 + 91);
        let now = T0 + 1_000;

        let at_mtp = mined_block(&storage, 6, prev.hash(), T0 + 90, vec![coinbase_to(&addr, block_subsidy(6), chain_id)]);
        assert!(matches!(
            storage.apply_block_at(&at_mtp, now).unwrap_err(),
            StorageError::TimestampNotAfterMedian { timestamp, median_time_past }
                if timestamp == T0 + 90 && median_time_past == T0 + 90
        ));
        // mtp + 1 (older than parent, but above the median) is valid.
        let after_mtp = mined_block(&storage, 6, prev.hash(), T0 + 91, vec![coinbase_to(&addr, block_subsidy(6), chain_id)]);
        storage.apply_block_at(&after_mtp, now).expect("mtp+1 accepted");
    }

    #[test]
    fn timestamp_future_bound_boundary() {
        let tmp = TempDb::new("future_boundary");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);
        let now = T0 + 10;
        let limit = now + crate::pow::MAX_FUTURE_BLOCK_TIME_SECS;

        let too_far = mined_block(&storage, 1, genesis.hash(), limit + 1, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        assert!(matches!(
            storage.apply_block_at(&too_far, now).unwrap_err(),
            StorageError::TimestampTooFarInFuture { timestamp, max_allowed }
                if timestamp == limit + 1 && max_allowed == limit
        ));
        let at_limit = mined_block(&storage, 1, genesis.hash(), limit, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        storage.apply_block_at(&at_limit, now).expect("exactly now+300 accepted");
    }

    #[test]
    fn rejects_wrong_difficulty_target_and_bad_pow() {
        let tmp = TempDb::new("pow_rejections");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);
        let ts = T0 + 30;

        // Wrong target (easier than required is impossible at the limit, so make it harder).
        let mut wrong = mined_block(&storage, 1, genesis.hash(), ts, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        wrong.header.target[0] = 0x00;
        assert!(grind_nonce(&mut wrong.header, 0, 10_000_000));
        assert!(matches!(
            storage.apply_block_at(&wrong, ts).unwrap_err(),
            StorageError::InvalidDifficultyTarget
        ));

        // Correct target, but a nonce that does NOT satisfy it.
        let mut bad_pow = mined_block(&storage, 1, genesis.hash(), ts, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        let mut nonce = bad_pow.header.nonce.wrapping_add(1);
        loop {
            bad_pow.header.nonce = nonce;
            if !crate::pow::meets_target(&bad_pow.header.pow_hash(), &bad_pow.header.target) {
                break;
            }
            nonce += 1;
        }
        assert!(matches!(
            storage.apply_block_at(&bad_pow, ts).unwrap_err(),
            StorageError::InsufficientProofOfWork
        ));
        assert_eq!(storage.tip_height().unwrap(), Some(0));
    }

    #[test]
    fn pow_boundary_hash_equal_to_target_is_valid() {
        // The comparison is inclusive: a hash exactly equal to the target must pass.
        let h = [0x07u8; 32];
        assert!(crate::pow::meets_target(&h, &h));
        let mut higher = h;
        higher[31] = 0x08;
        assert!(!crate::pow::meets_target(&higher, &h));
    }

    #[test]
    fn difficulty_adjusts_per_block_from_timestamps() {
        let tmp = TempDb::new("difficulty_adjust");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);
        // Genesis sits at the easiest target (POW_LIMIT): a slow block cannot ease past it...
        let slow = mined_block(&storage, 1, genesis.hash(), T0 + 300, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        assert_eq!(slow.header.target, crate::pow::POW_LIMIT);
        storage.apply_block_at(&slow, T0 + 300).unwrap();
        // ...while a fast follow-up block (1 s later) must be strictly harder.
        let fast = mined_block(&storage, 2, slow.hash(), T0 + 301, vec![coinbase_to(&addr, block_subsidy(2), chain_id)]);
        assert!(fast.header.target < slow.header.target);
        storage.apply_block_at(&fast, T0 + 301).unwrap();
        let req = storage.next_block_requirements().unwrap().unwrap();
        assert_eq!(req.parent_target, fast.header.target);
        assert_eq!(req.height, 3);
    }

    #[test]
    fn genesis_target_and_premine_cap_rules() {
        let tmp = TempDb::new("genesis_rules");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"founder");
        let zero_target = Block::new(1, 0, [0u8; 32], T0, [0u8; 32], 0, vec![coinbase_to(&addr, COIN_UNIT, GENESIS_CHAIN_ID)]);
        assert!(matches!(
            storage.apply_block_at(&zero_target, T0).unwrap_err(),
            StorageError::InvalidDifficultyTarget
        ));
        let over_cap = Block::new(
            1,
            0,
            [0u8; 32],
            T0,
            DEVNET_GENESIS_TARGET,
            0,
            vec![coinbase_to(&addr, MAX_SUPPLY_UNITS + 1, GENESIS_CHAIN_ID)],
        );
        assert!(matches!(
            storage.apply_block_at(&over_cap, T0).unwrap_err(),
            StorageError::Consensus(ConsensusError::SupplyCapExceeded)
        ));
    }

    #[test]
    fn identical_coinbases_in_different_blocks_do_not_collide() {
        let tmp = TempDb::new("coinbase_uniqueness");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);
        let b1 = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        storage.apply_block_at(&b1, T0 + 30).unwrap();
        let b2 = mined_block(&storage, 2, b1.hash(), T0 + 60, vec![coinbase_to(&addr, block_subsidy(2), chain_id)]);
        assert_eq!(b1.transactions[0].txid(), b2.transactions[0].txid(), "premise: identical coinbases");
        storage.apply_block_at(&b2, T0 + 60).unwrap();
        assert_eq!(storage.get_utxos_for_address(&addr).unwrap().len(), 3);
        let bal = storage.get_balance(&addr).unwrap();
        assert_eq!(bal.spendable, 100 * COIN_UNIT);
        assert_eq!(bal.locked, block_subsidy(1) + block_subsidy(2)); // immature coinbases
    }

    #[test]
    fn coinbase_maturity_consensus_boundary() {
        use crate::COINBASE_MATURITY;
        let tmp = TempDb::new("maturity_consensus");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let pk_bytes = pk.into_bytes();
        let miner = derive_address(&pk_bytes);
        let other = derive_address(b"other-miner");
        let bob = derive_address(b"bob");
        let (genesis, chain_id) = simple_genesis(&storage, &other);

        // Block 1 pays the miner key; created_height = 1, so it matures at 101.
        let cb1 = coinbase_to(&miner, block_subsidy(1), chain_id);
        let outpoint = OutPoint { txid: cb1.coinbase_txid(1), vout: 0 };
        let mut prev = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![cb1]);
        storage.apply_block_at(&prev, T0 + 30).unwrap();
        assert_eq!(
            storage.get_utxo(&outpoint).unwrap().unwrap().unlock_height,
            1 + COINBASE_MATURITY
        );
        // Filler blocks 2..=99 (paying someone else).
        for h in 2..=99u64 {
            let ts = T0 + 30 * h;
            let b = mined_block(&storage, h, prev.hash(), ts, vec![coinbase_to(&other, block_subsidy(h), chain_id)]);
            storage.apply_block_at(&b, ts).unwrap();
            prev = b;
        }
        let spend = || {
            sign_tx(
                chain_id,
                vec![(outpoint.clone(), &pk_bytes, &sk)],
                vec![TxOutput { value: COIN_UNIT, address: bob.clone(), unlock_height: 0 }],
            )
        };

        // Block at height 100 = created + 99: spend MUST fail.
        let ts100 = T0 + 30 * 100;
        let early = mined_block(&storage, 100, prev.hash(), ts100, vec![coinbase_to(&other, block_subsidy(100), chain_id), spend()]);
        assert!(matches!(
            storage.apply_block_at(&early, ts100).unwrap_err(),
            StorageError::Consensus(ConsensusError::UtxoLocked { unlock_height: 101, current_height: 100 })
        ));
        assert_eq!(storage.tip_height().unwrap(), Some(99));
        let plain = mined_block(&storage, 100, prev.hash(), ts100, vec![coinbase_to(&other, block_subsidy(100), chain_id)]);
        storage.apply_block_at(&plain, ts100).unwrap();
        let bal = storage.get_balance(&miner).unwrap();
        assert_eq!((bal.spendable, bal.locked), (0, block_subsidy(1)), "tip=created+99 is locked");

        // Block at height 101 = created + 100: spend MUST succeed.
        let ts101 = T0 + 30 * 101;
        let ok = mined_block(&storage, 101, plain.hash(), ts101, vec![coinbase_to(&other, block_subsidy(101), chain_id), spend()]);
        storage.apply_block_at(&ok, ts101).expect("matured coinbase spends at created+100");
        assert!(storage.get_utxo(&outpoint).unwrap().is_none());
    }

    #[test]
    fn chain_id_is_derived_and_stored_at_genesis() {
        let tmp = TempDb::new("chain_id_genesis");
        let addr = derive_address(b"miner");
        let expected_chain_id = {
            let storage = ChainStorage::open(&tmp.path).unwrap();
            let (genesis, chain_id) = simple_genesis(&storage, &addr);

            // chain_id() returns the derived value after genesis.
            let stored = storage.chain_id().unwrap().expect("chain_id persisted");
            assert_eq!(stored, chain_id);
            assert_ne!(stored, GENESIS_CHAIN_ID);

            // It is deterministic: SHA-256("QTMC_CHAIN_ID_V1" || genesis_hash).
            let manually = chain_id_from_genesis_hash(&genesis.hash());
            assert_eq!(stored, manually);

            chain_id
        };

        // Reopening preserves chain_id.
        let reopened = ChainStorage::open(&tmp.path).unwrap();
        assert_eq!(reopened.chain_id().unwrap(), Some(expected_chain_id));
    }

    #[test]
    fn apply_block_at_rejects_mismatched_chain_id() {
        let tmp = TempDb::new("chain_id_mismatch");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // A block with a wrong chain_id must be rejected.
        let wrong_chain_id = [9u8; 32];
        let bad_tx = coinbase_to(&addr, block_subsidy(1), wrong_chain_id);
        let bad_block = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![bad_tx]);
        let err = storage
            .apply_block_at(&bad_block, T0 + 30)
            .unwrap_err();
        assert!(matches!(
            err,
            StorageError::Consensus(ConsensusError::TransactionChainIdMismatch { expected, got })
                if expected == chain_id && got == wrong_chain_id
        ));
        assert_eq!(storage.tip_height().unwrap(), Some(0));

        // A block with the correct chain_id is accepted.
        let good_tx = coinbase_to(&addr, block_subsidy(1), chain_id);
        let good_block = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![good_tx]);
        storage.apply_block_at(&good_block, T0 + 30).unwrap();
        assert_eq!(storage.tip_height().unwrap(), Some(1));
    }

    #[test]
    fn genesis_transaction_uses_genesis_chain_id() {
        let tmp = TempDb::new("genesis_chain_id");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");

        // Genesis block's transaction must use GENESIS_CHAIN_ID.
        let genesis_tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: 100 * COIN_UNIT,
                address: addr.to_string(),
                unlock_height: 0,
            }],
        };
        let genesis = Block::new(
            1,
            0,
            [0u8; 32],
            T0,
            DEVNET_GENESIS_TARGET,
            0,
            vec![genesis_tx],
        );
        storage.apply_block_at(&genesis, T0).unwrap();
        assert_eq!(storage.chain_id().unwrap().unwrap(), chain_id_from_genesis_hash(&genesis.hash()));
    }

    #[test]
    fn non_genesis_block_rejects_genesis_chain_id() {
        let tmp = TempDb::new("non_genesis_genesis_id");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // A non-genesis block whose tx uses GENESIS_CHAIN_ID must be rejected.
        let bad_tx = coinbase_to(&addr, block_subsidy(1), GENESIS_CHAIN_ID);
        let bad_block = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![bad_tx]);
        let err = storage
            .apply_block_at(&bad_block, T0 + 30)
            .unwrap_err();
        assert!(matches!(
            err,
            StorageError::Consensus(ConsensusError::TransactionChainIdMismatch { expected, got })
                if expected == chain_id && got == GENESIS_CHAIN_ID
        ));
    }

    // ---- Reorg / rollback tests ----

    /// Build a valid block on top of `parent` using the consensus-computed target for
    /// `timestamp`. Devnet difficulty is low enough that `grind_nonce` always succeeds.
    fn reorg_child(parent: &Block, height: u64, timestamp: u64, txs: Vec<Transaction>) -> Block {
        let target = next_target(&parent.header.target, parent.header.timestamp, timestamp);
        let mut block = Block::new(1, height, parent.hash(), timestamp, target, 0, txs);
        assert!(
            grind_nonce(&mut block.header, 0, 10_000_000),
            "devnet PoW is trivial"
        );
        block
    }

    #[test]
    fn rollback_block_restores_pre_block_state() {
        let tmp = TempDb::new("rollback");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let b1 = reorg_child(
            &genesis,
            1,
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        let b1_hash = b1.hash();
        storage.apply_block_at(&b1, T0 + 30).unwrap();
        assert_eq!(storage.tip_height().unwrap(), Some(1));

        // The coinbase output added by b1 must be present before rollback.
        let b1_coinbase_outpoint = OutPoint {
            txid: b1.transactions[0].coinbase_txid(1),
            vout: 0,
        };
        assert!(storage.get_utxo(&b1_coinbase_outpoint).unwrap().is_some());
        assert_eq!(storage.total_minted_units().unwrap(), 100 * COIN_UNIT + block_subsidy(1));

        // Roll back b1: tip returns to genesis, coinbase output removed, totals restored.
        storage.rollback_block(&b1_hash).unwrap();
        assert_eq!(storage.tip_height().unwrap(), Some(0));
        assert_eq!(
            storage.tip().unwrap(),
            Some(ChainTip {
                height: 0,
                hash: genesis.hash(),
            })
        );
        assert_eq!(storage.total_minted_units().unwrap(), 100 * COIN_UNIT);
        assert!(storage.get_utxo(&b1_coinbase_outpoint).unwrap().is_none());
    }

    #[test]
    fn reorganize_to_switches_to_heavier_side_chain() {
        let tmp = TempDb::new("reorg");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Main chain: genesis -> b1(1) -> b2(2) -> b3(3). Tip at height 3.
        let b1 = reorg_child(
            &genesis,
            1,
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        let b2 = reorg_child(
            &b1,
            2,
            T0 + 60,
            vec![coinbase_to(&addr, block_subsidy(2), chain_id)],
        );
        let b3 = reorg_child(
            &b2,
            3,
            T0 + 90,
            vec![coinbase_to(&addr, block_subsidy(3), chain_id)],
        );
        storage.apply_block_at(&b1, T0 + 30).unwrap();
        storage.apply_block_at(&b2, T0 + 60).unwrap();
        storage.apply_block_at(&b3, T0 + 90).unwrap();
        assert_eq!(storage.tip_height().unwrap(), Some(3));

        // Side chain forks at b1 and extends one block further (4 blocks beyond the shared
        // genesis+b1 prefix vs 2 on the main chain), so it has more cumulative work.
        // Use offset timestamps so side-chain blocks differ from main-chain blocks at the
        // same height (deterministic PoW would otherwise produce identical blocks).
        let s2 = reorg_child(
            &b1,
            2,
            T0 + 61,
            vec![coinbase_to(&addr, block_subsidy(2), chain_id)],
        );
        let s3 = reorg_child(
            &s2,
            3,
            T0 + 91,
            vec![coinbase_to(&addr, block_subsidy(3), chain_id)],
        );
        let s4 = reorg_child(
            &s3,
            4,
            T0 + 121,
            vec![coinbase_to(&addr, block_subsidy(4), chain_id)],
        );
        let s5 = reorg_child(
            &s4,
            5,
            T0 + 151,
            vec![coinbase_to(&addr, block_subsidy(5), chain_id)],
        );

        // Store side-chain blocks (structural validation only; updates best-chain tip).
        storage.store_unvalidated_block(&s2).unwrap();
        storage.store_unvalidated_block(&s3).unwrap();
        storage.store_unvalidated_block(&s4).unwrap();
        storage.store_unvalidated_block(&s5).unwrap();

        // Best tip should now be the side chain (s5 at height 5).
        let best = storage.get_best_tip().unwrap().unwrap();
        assert_eq!(best.height, 5);
        assert_eq!(best.hash, s5.hash());

        // Activate the best chain -> reorg from b3 to s5.
        let reorg = storage.activate_best_chain().unwrap().unwrap();
        assert_eq!(reorg.undone_blocks, vec![b3.hash(), b2.hash()]);
        assert_eq!(
            reorg.applied_blocks,
            vec![s2.hash(), s3.hash(), s4.hash(), s5.hash()]
        );

        // Tip is now the side chain.
        assert_eq!(storage.tip_height().unwrap(), Some(5));
        assert_eq!(
            storage.tip().unwrap(),
            Some(ChainTip {
                height: 5,
                hash: s5.hash(),
            })
        );

        // Side-chain blocks are retrievable by hash (s5 is on the active tip); main-chain
        // orphaned blocks remain stored directly by hash, though the height index no
        // longer resolves rolled-back blocks such as b3.
        assert!(storage.get_block_by_hash(&s5.hash()).unwrap().is_some());
        assert!(storage.get_block_by_hash_direct(&b3.hash()).unwrap().is_some());
        assert_eq!(storage.get_block_by_hash(&b3.hash()).unwrap(), None);

        // `active_height_of` (used by the P2P block locator) follows the active chain only.
        assert_eq!(storage.active_height_of(&genesis.hash()).unwrap(), Some(0));
        assert_eq!(storage.active_height_of(&b1.hash()).unwrap(), Some(1));
        assert_eq!(storage.active_height_of(&s5.hash()).unwrap(), Some(5));
        assert_eq!(storage.active_height_of(&b3.hash()).unwrap(), None);
        assert_eq!(storage.active_height_of(&b2.hash()).unwrap(), None);
        assert_eq!(storage.active_height_of(&[7u8; 32]).unwrap(), None);
    }

    #[test]
    fn activate_best_chain_noop_when_current_tip_is_best() {
        let tmp = TempDb::new("activate_noop");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let b1 = reorg_child(
            &genesis,
            1,
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        storage.apply_block_at(&b1, T0 + 30).unwrap();

        // Current tip is already the best -> no reorg.
        let reorg = storage.activate_best_chain().unwrap();
        assert!(reorg.is_none());
        assert_eq!(storage.tip_height().unwrap(), Some(1));
    }

    #[test]
    fn reorganize_to_noop_when_same_tip() {
        let tmp = TempDb::new("reorg_noop");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let b1 = reorg_child(
            &genesis,
            1,
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        storage.apply_block_at(&b1, T0 + 30).unwrap();

        let reorg = storage.reorganize_to(&b1.hash()).unwrap();
        assert!(reorg.is_none());
    }

    // ---- Fix 1: timestamp handling in reorganize_to ----

    /// Replaying a valid side-chain block onto a branch must not be falsely rejected
    /// as "too far in the future" just because `unix_now()` (the wall clock) lags
    /// behind the block's own timestamp. The validator clock used for the future
    /// bound is the block's timestamp; MTP and all other consensus checks still run.
    /// `store_unvalidated_block` enforces the now+300s future bound at store time,
    /// so the block timestamp must be within that window; `reorganize_to` then uses
    /// the block's own timestamp for MTP rather than wall clock.
    #[test]
    fn reorganize_to_uses_block_timestamp_not_wall_clock() {
        let tmp = TempDb::new("reorg_timestamp");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // A side-chain block whose timestamp is in the future relative to the wall
        // clock but within the now+300s bound enforced by store_unvalidated_block.
        // The old code path (apply_block_at(&block, unix_now())) would reject this
        // if it used wall-clock now for the future bound; reorganize_to must use the
        // block's timestamp for MTP/future checks.
        let future_ts = unix_now() + 100;
        let s1 = reorg_child(
            &genesis,
            1,
            future_ts,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        storage.store_unvalidated_block(&s1).unwrap();

        // Replaying the valid block onto the branch succeeds.
        let reorg = storage
            .reorganize_to(&s1.hash())
            .unwrap()
            .expect("reorg to future-timestamped valid block should succeed");
        assert_eq!(reorg.applied_blocks, vec![s1.hash()]);
        assert_eq!(storage.tip_height().unwrap(), Some(1));
        assert_eq!(storage.tip().unwrap().unwrap().hash, s1.hash());
    }

    // ---- Fix 2: best-tip safety on invalid blocks ----

    /// If a candidate best tip stored via `store_unvalidated_block` fails consensus
    /// validation during `reorganize_to` / `activate_best_chain`, `META_BEST_TIP_HASH`
    /// / `META_BEST_TIP_WORK` must not point at the invalid block; it is demoted and
    /// the best tip is recomputed from the remaining valid blocks.
    #[test]
    fn activate_best_chain_demotes_invalid_candidate_best_tip() {
        let tmp = TempDb::new("demote_invalid");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Main chain: genesis -> b1 -> b2 -> b3 (tip at height 3).
        let b1 = reorg_child(
            &genesis,
            1,
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        let b2 = reorg_child(
            &b1,
            2,
            T0 + 60,
            vec![coinbase_to(&addr, block_subsidy(2), chain_id)],
        );
        let b3 = reorg_child(
            &b2,
            3,
            T0 + 90,
            vec![coinbase_to(&addr, block_subsidy(3), chain_id)],
        );
        storage.apply_block_at(&b1, T0 + 30).unwrap();
        storage.apply_block_at(&b2, T0 + 60).unwrap();
        storage.apply_block_at(&b3, T0 + 90).unwrap();
        assert_eq!(storage.tip_height().unwrap(), Some(3));

        // Side chain: genesis -> b1 -> s2 -> s3(bogus spend). s3 has valid PoW and
        // passes `store_unvalidated_block` (header/merkle/coinbase checks), but its
        // second transaction spends a non-existent UTXO, so `apply_block_at` rejects it.
        let s2 = reorg_child(
            &b1,
            2,
            T0 + 61,
            vec![coinbase_to(&addr, block_subsidy(2), chain_id)],
        );
        let s3_ts = T0 + 91;
        let s3_target = next_target(&s2.header.target, s2.header.timestamp, s3_ts);
        let bogus_tx = Transaction {
            version: 1,
            chain_id,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: [9u8; 32], vout: 0 },
                // Valid-length but dummy key/signature: the UTXO doesn't exist,
                // so the failure must be MissingUtxo, not InvalidPublicKeyLength.
                public_key: vec![0u8; ml_dsa_65::PK_LEN],
                signature: vec![0u8; ml_dsa_65::SIG_LEN],
            }],
            outputs: vec![TxOutput {
                value: 1000,
                address: addr.to_string(),
                unlock_height: 0,
            }],
        };
        let mut s3 = Block::new(
            1,
            3,
            s2.hash(),
            s3_ts,
            s3_target,
            0,
            vec![coinbase_to(&addr, block_subsidy(3), chain_id), bogus_tx],
        );
        // Grind a valid nonce so s3 passes store_unvalidated_block's PoW check.
        assert!(
            grind_nonce(&mut s3.header, 0, 1_000_000),
            "devnet PoW is trivial"
        );
        assert!(crate::pow::meets_target(&s3.header.pow_hash(), &s3.header.target));

        // Store the side-chain candidates (structural validation only).
        storage.store_unvalidated_block(&s2).unwrap();
        storage.store_unvalidated_block(&s3).unwrap();

        // Forcing a reorg to s3 attempts to apply s3 and fails because its bogus
        // transaction spends a non-existent UTXO. `reorganize_to` uses the same
        // block-application path that `activate_best_chain` uses.
        let err = storage.reorganize_to(&s3.hash()).unwrap_err();
        assert!(matches!(err, StorageError::MissingUtxo(_)));

        // The invalid block s3 must no longer be the best tip.
        let best_after = storage.get_best_tip().unwrap().unwrap();
        assert_ne!(best_after.hash, s3.hash(), "invalid block demoted from best tip");

        // The current tip is the last successfully applied side-chain block (s2).
        assert_eq!(storage.tip_height().unwrap(), Some(2));
        assert_eq!(storage.tip().unwrap().unwrap().hash, s2.hash());
    }

    // ---- Fix 3: height index cleanup on rollback/reorg ----

    /// `rollback_block` removes the rolled-back block from `BLOCKS_BY_HEIGHT` (at its
    /// height) and `BLOCK_HASH_TO_HEIGHT` (by its hash), so `get_block_by_height` and
    /// `get_block_by_hash` no longer resolve it, while `get_block_by_hash_direct`
    /// still returns the stored block.
    #[test]
    fn rollback_block_removes_height_index_entries() {
        let tmp = TempDb::new("rollback_height_index");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let b1 = reorg_child(
            &genesis,
            1,
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        storage.apply_block_at(&b1, T0 + 30).unwrap();
        assert_eq!(storage.tip_height().unwrap(), Some(1));

        // Height index resolves b1 before rollback.
        assert!(storage.get_block_by_height(1).unwrap().is_some());
        assert!(storage.get_block_by_hash(&b1.hash()).unwrap().is_some());

        storage.rollback_block(&b1.hash()).unwrap();
        assert_eq!(storage.tip_height().unwrap(), Some(0));

        // Height index entries are gone.
        assert_eq!(storage.get_block_by_height(1).unwrap(), None);
        assert_eq!(storage.get_block_by_hash(&b1.hash()).unwrap(), None);
        // The block data itself remains stored (retrievable directly by hash).
        assert!(storage.get_block_by_hash_direct(&b1.hash()).unwrap().is_some());
    }

    /// Reorging to a shorter branch rolls back the intervening blocks and cleans up
    /// their height-index entries.
    #[test]
    fn reorg_to_shorter_branch_cleans_height_index() {
        let tmp = TempDb::new("reorg_shorter");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Main chain: genesis -> b1 -> b2 -> b3 (tip at height 3).
        let b1 = reorg_child(
            &genesis,
            1,
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        let b2 = reorg_child(
            &b1,
            2,
            T0 + 60,
            vec![coinbase_to(&addr, block_subsidy(2), chain_id)],
        );
        let b3 = reorg_child(
            &b2,
            3,
            T0 + 90,
            vec![coinbase_to(&addr, block_subsidy(3), chain_id)],
        );
        storage.apply_block_at(&b1, T0 + 30).unwrap();
        storage.apply_block_at(&b2, T0 + 60).unwrap();
        storage.apply_block_at(&b3, T0 + 90).unwrap();
        assert_eq!(storage.tip_height().unwrap(), Some(3));

        // Reorg back to b1 (a shorter branch): rolls back b3 and b2.
        let reorg = storage
            .reorganize_to(&b1.hash())
            .unwrap()
            .expect("reorg to shorter branch");
        assert_eq!(reorg.undone_blocks, vec![b3.hash(), b2.hash()]);
        assert!(reorg.applied_blocks.is_empty());
        assert_eq!(storage.tip_height().unwrap(), Some(1));

        // Height index cleaned up for rolled-back heights/hashes.
        assert_eq!(storage.get_block_by_height(3).unwrap(), None);
        assert_eq!(storage.get_block_by_height(2).unwrap(), None);
        assert!(storage.get_block_by_height(1).unwrap().is_some());
        assert_eq!(storage.get_block_by_hash(&b3.hash()).unwrap(), None);
        assert_eq!(storage.get_block_by_hash(&b2.hash()).unwrap(), None);
        assert!(storage.get_block_by_hash(&b1.hash()).unwrap().is_some());
        // Block data remains directly retrievable by hash.
        assert!(storage.get_block_by_hash_direct(&b3.hash()).unwrap().is_some());
    }

    // ---- Consensus parameter/header/transaction bounds tests ----

    /// Build a transaction with `n` inputs, each with a zero-length public key.
    /// The input-count bound check fires before UTXO lookup, so dummy outpoints are fine.
    fn tx_with_n_inputs(n: usize, chain_id: [u8; 32]) -> Transaction {
        Transaction {
            version: 1,
            chain_id,
            inputs: (0..n)
                .map(|i| TxInput {
                    prev_out: OutPoint { txid: [i as u8; 32], vout: i as u32 },
                    public_key: Vec::new(),
                    signature: Vec::new(),
                })
                .collect(),
            outputs: vec![TxOutput {
                value: 1000,
                address: derive_address(b"dummy-out"),
                unlock_height: 0,
            }],
        }
    }

    /// Build a transaction with one dummy input and `n` valid-format outputs.
    fn tx_with_n_outputs(n: usize, chain_id: [u8; 32]) -> Transaction {
        let out_addr = derive_address(b"dummy-out");
        Transaction {
            version: 1,
            chain_id,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: [9u8; 32], vout: 0 },
                public_key: Vec::new(),
                signature: Vec::new(),
            }],
            outputs: (0..n)
                .map(|_| TxOutput {
                    value: 1000,
                    address: out_addr.clone(),
                    unlock_height: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn block_version_must_be_one() {
        let tmp = TempDb::new("block_version");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Version 0 (below supported) is rejected before PoW is checked.
        let mut bad = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        bad.header.version = 0;
        let err = storage.apply_block_at(&bad, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::UnsupportedBlockVersion { expected: 1, got: 0 })),
            "unexpected error: {err:?}"
        );

        // Version 2 (above supported) is rejected before PoW is checked.
        let mut bad2 = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        bad2.header.version = 2;
        let err = storage.apply_block_at(&bad2, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::UnsupportedBlockVersion { expected: 1, got: 2 })),
            "unexpected error: {err:?}"
        );

        // Version 1 is accepted.
        let good = mined_block(&storage, 1, genesis.hash(), T0 + 30, vec![coinbase_to(&addr, block_subsidy(1), chain_id)]);
        storage.apply_block_at(&good, T0 + 30).expect("version 1 block is accepted");
    }

    #[test]
    fn tx_version_must_be_one() {
        let tmp = TempDb::new("tx_version");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Non-coinbase tx with version 0 is rejected.
        let bad_tx = Transaction {
            version: 0,
            chain_id,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: [1u8; 32], vout: 0 },
                public_key: Vec::new(),
                signature: Vec::new(),
            }],
            outputs: vec![TxOutput {
                value: 1000,
                address: addr.clone(),
                unlock_height: 0,
            }],
        };
        let block = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![
                coinbase_to(&addr, block_subsidy(1), chain_id),
                bad_tx,
            ],
        );
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::UnsupportedTxVersion { expected: 1, got: 0 })),
            "unexpected error: {err:?}"
        );

        // Non-coinbase tx with version 2 is rejected.
        let bad_tx2 = Transaction {
            version: 2,
            chain_id,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: [2u8; 32], vout: 0 },
                public_key: Vec::new(),
                signature: Vec::new(),
            }],
            outputs: vec![TxOutput {
                value: 1000,
                address: addr.clone(),
                unlock_height: 0,
            }],
        };
        let block2 = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![
                coinbase_to(&addr, block_subsidy(1), chain_id),
                bad_tx2,
            ],
        );
        let err = storage.apply_block_at(&block2, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::UnsupportedTxVersion { expected: 1, got: 2 })),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn too_many_inputs_rejected() {
        let tmp = TempDb::new("too_many_inputs");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let tx = tx_with_n_inputs(crate::MAX_TX_INPUTS + 1, chain_id);
        let block = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id), tx],
        );
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::TooManyInputs { got, max }) if got == crate::MAX_TX_INPUTS + 1 && max == crate::MAX_TX_INPUTS),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn inputs_at_limit_pass_structural_check() {
        let tmp = TempDb::new("inputs_at_limit");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Exactly MAX_TX_INPUTS inputs passes the TooManyInputs check. It fails later at
        // InvalidPublicKeyLength (dummy keys are zero-length), but not at the input-count bound.
        let tx = tx_with_n_inputs(crate::MAX_TX_INPUTS, chain_id);
        let block = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id), tx],
        );
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            !matches!(err, StorageError::Consensus(ConsensusError::TooManyInputs { .. })),
            "MAX_TX_INPUTS inputs must not trigger TooManyInputs, got {err:?}"
        );
    }

    #[test]
    fn too_many_outputs_rejected() {
        let tmp = TempDb::new("too_many_outputs");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let tx = tx_with_n_outputs(crate::MAX_TX_OUTPUTS + 1, chain_id);
        let block = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id), tx],
        );
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::TooManyOutputs { got, max }) if got == crate::MAX_TX_OUTPUTS + 1 && max == crate::MAX_TX_OUTPUTS),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn outputs_at_limit_pass_structural_check() {
        let tmp = TempDb::new("outputs_at_limit");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Exactly MAX_TX_OUTPUTS outputs passes the TooManyOutputs check. It fails later at
        // InvalidPublicKeyLength (dummy input key is zero-length), but not at the output-count bound.
        let tx = tx_with_n_outputs(crate::MAX_TX_OUTPUTS, chain_id);
        let block = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id), tx],
        );
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            !matches!(err, StorageError::Consensus(ConsensusError::TooManyOutputs { .. })),
            "MAX_TX_OUTPUTS outputs must not trigger TooManyOutputs, got {err:?}"
        );
    }

    #[test]
    fn transaction_too_large_rejected() {
        let tmp = TempDb::new("tx_too_large");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let (pk, _sk) = ml_dsa_65::try_keygen().expect("keygen succeeds");
        let pk_bytes = pk.into_bytes().to_vec();

        // 20 full-length inputs definitely exceed MAX_TX_BYTES (100,000).
        let inputs: Vec<TxInput> = (0..20)
            .map(|i| TxInput {
                prev_out: OutPoint { txid: [i as u8; 32], vout: 0 },
                public_key: pk_bytes.clone(),
                signature: vec![0u8; ml_dsa_65::SIG_LEN],
            })
            .collect();
        let tx = Transaction {
            version: 1,
            chain_id,
            inputs,
            outputs: vec![TxOutput {
                value: 1000,
                address: addr.clone(),
                unlock_height: 0,
            }],
        };
        assert!(tx.serialized_size() > crate::MAX_TX_BYTES, "tx size {:} > MAX_TX_BYTES {:}", tx.serialized_size(), crate::MAX_TX_BYTES);
        let block = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id), tx],
        );
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::TransactionTooLarge { got, max }) if got > crate::MAX_TX_BYTES && max == crate::MAX_TX_BYTES),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn transaction_under_size_limit_passes_size_check() {
        let tmp = TempDb::new("tx_under_size");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let (pk, _sk) = ml_dsa_65::try_keygen().expect("keygen succeeds");
        let pk_bytes = pk.into_bytes().to_vec();

        // 10 full-length inputs are well under MAX_TX_BYTES; the size check passes.
        let inputs: Vec<TxInput> = (0..10)
            .map(|i| TxInput {
                prev_out: OutPoint { txid: [i as u8; 32], vout: 0 },
                public_key: pk_bytes.clone(),
                signature: vec![0u8; ml_dsa_65::SIG_LEN],
            })
            .collect();
        let tx = Transaction {
            version: 1,
            chain_id,
            inputs,
            outputs: vec![TxOutput {
                value: 1000,
                address: addr.clone(),
                unlock_height: 0,
            }],
        };
        assert!(tx.serialized_size() < crate::MAX_TX_BYTES, "tx size {:} < MAX_TX_BYTES {:}", tx.serialized_size(), crate::MAX_TX_BYTES);
        let block = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id), tx],
        );
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            !matches!(err, StorageError::Consensus(ConsensusError::TransactionTooLarge { .. })),
            "tx under MAX_TX_BYTES must not trigger TransactionTooLarge, got {err:?}"
        );
    }

    #[test]
    fn too_many_block_transactions_rejected() {
        let tmp = TempDb::new("too_many_block_txs");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, _chain_id) = simple_genesis(&storage, &addr);

        // MAX_BLOCK_TXS + 1 transactions is rejected before PoW is checked.
        let filler_tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: 1000,
                address: addr.clone(),
                unlock_height: 0,
            }],
        };
        let mut txs = Vec::with_capacity(crate::MAX_BLOCK_TXS + 1);
        for _ in 0..=crate::MAX_BLOCK_TXS {
            txs.push(filler_tx.clone());
        }
        let req = storage.next_block_requirements().unwrap().unwrap();
        let block = Block::new(1, 1, genesis.hash(), T0 + 30, req.target_for(T0 + 30), 0, txs);
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::TooManyBlockTransactions { got, max }) if got == crate::MAX_BLOCK_TXS + 1 && max == crate::MAX_BLOCK_TXS),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn public_key_length_pre_filtered() {
        let tmp = TempDb::new("pk_length");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // A 32-byte public key (wrong length) is rejected at InvalidPublicKeyLength
        // before any ML-DSA verification is attempted.
        let tx = Transaction {
            version: 1,
            chain_id,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: [1u8; 32], vout: 0 },
                public_key: vec![0u8; 32],
                signature: vec![0u8; ml_dsa_65::SIG_LEN],
            }],
            outputs: vec![TxOutput {
                value: 1000,
                address: addr.clone(),
                unlock_height: 0,
            }],
        };
        let block = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id), tx],
        );
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::InvalidPublicKeyLength { got: 32, expected }) if expected == ml_dsa_65::PK_LEN),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn signature_length_pre_filtered() {
        let tmp = TempDb::new("sig_length");
        let storage = ChainStorage::open(&tmp.path).unwrap();

        // Create genesis with a known key pair so we have a spendable UTXO.
        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen succeeds");
        let pk_bytes = pk.into_bytes().to_vec();
        let addr = derive_address(&pk_bytes);

        let genesis_tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![],
            outputs: vec![TxOutput {
                value: 1000 * COIN_UNIT,
                address: addr.clone(),
                unlock_height: 0,
            }],
        };
        let genesis_txid = genesis_tx.txid();
        let genesis = Block::new(
            1, 0, [0u8; 32], T0, DEVNET_GENESIS_TARGET, 0, vec![genesis_tx],
        );
        let chain_id = chain_id_from_genesis_hash(&genesis.hash());
        storage.apply_block_at(&genesis, T0).expect("genesis applies");

        // Build a spending transaction, sign it, then truncate the signature to a wrong length.
        let mut tx = Transaction {
            version: 1,
            chain_id,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: genesis_txid, vout: 0 },
                public_key: pk_bytes,
                signature: vec![0u8; ml_dsa_65::SIG_LEN],
            }],
            outputs: vec![TxOutput {
                value: 500 * COIN_UNIT,
                address: derive_address(b"recipient"),
                unlock_height: 0,
            }],
        };
        let digest = tx.signing_digest();
        let sig = sk.try_sign(&digest, &[]).expect("signing succeeds");
        tx.inputs[0].signature = sig.to_vec();
        // Overwrite with a wrong-length signature.
        tx.inputs[0].signature = vec![0u8; 64];

        let block = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id), tx],
        );
        let err = storage.apply_block_at(&block, T0 + 30).unwrap_err();
        assert!(
            matches!(err, StorageError::Consensus(ConsensusError::InvalidSignatureLength { got: 64, expected }) if expected == ml_dsa_65::SIG_LEN),
            "unexpected error: {err:?}"
        );
    }

    // ---- Bug 1 & Bug 2: store_unvalidated_block structural validation ----

    /// Bug 1: an empty block is rejected before any indexing — no panic on `transactions[0]`.
    #[test]
    fn store_unvalidated_block_rejects_empty_block_without_panic() {
        let tmp = TempDb::new("empty_block");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (_genesis, _chain_id) = simple_genesis(&storage, &addr);

        let empty = Block::new(
            1,
            1,
            [0u8; 32],
            T0 + 30,
            DEVNET_GENESIS_TARGET,
            0,
            vec![],
        );
        let err = storage.store_unvalidated_block(&empty).unwrap_err();
        assert!(matches!(err, StorageError::EmptyBlock));
    }

    /// Bug 2: a block whose parent is unknown is rejected (`BlockNotFound`) and not stored.
    #[test]
    fn store_unvalidated_block_rejects_unknown_parent() {
        let tmp = TempDb::new("unknown_parent");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (_genesis, chain_id) = simple_genesis(&storage, &addr);

        let unknown_prev = [0xABu8; 32];
        let block = Block::new(
            1,
            1,
            unknown_prev,
            T0 + 30,
            DEVNET_GENESIS_TARGET,
            0,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        let err = storage.store_unvalidated_block(&block).unwrap_err();
        assert!(matches!(err, StorageError::BlockNotFound(h) if h == unknown_prev));
        // Nothing stored: direct lookup returns None.
        assert!(storage.get_block_by_hash_direct(&block.hash()).unwrap().is_none());
    }

    /// Bug 2: height must equal parent.height + 1.
    #[test]
    fn store_unvalidated_block_rejects_wrong_height() {
        let tmp = TempDb::new("wrong_height");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Parent is genesis (height 0), so expected height is 1; we send 5.
        let block = Block::new(
            1,
            5,
            genesis.hash(),
            T0 + 30,
            DEVNET_GENESIS_TARGET,
            0,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        let err = storage.store_unvalidated_block(&block).unwrap_err();
        assert!(matches!(
            err,
            StorageError::UnexpectedBlockHeight { expected: 1, got: 5 }
        ));
    }

    /// Bug 2: target must equal the expected EMA target for the parent.
    #[test]
    fn store_unvalidated_block_rejects_wrong_target() {
        let tmp = TempDb::new("wrong_target");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let mut wrong_target = genesis.header.target;
        wrong_target[0] ^= 0xFF; // definitely not the expected EMA target
        let block = Block::new(
            1,
            1,
            genesis.hash(),
            T0 + 30,
            wrong_target,
            0,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        let err = storage.store_unvalidated_block(&block).unwrap_err();
        assert!(matches!(err, StorageError::InvalidDifficultyTarget));
    }

    /// Bug 2: proof of work must meet the target.
    #[test]
    fn store_unvalidated_block_rejects_insufficient_pow() {
        let tmp = TempDb::new("insufficient_pow");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Valid target but nonce = 0 (no valid PoW).
        let block = Block::new(
            1,
            1,
            genesis.hash(),
            T0 + 30,
            genesis.header.target,
            0,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        let err = storage.store_unvalidated_block(&block).unwrap_err();
        assert!(matches!(err, StorageError::InsufficientProofOfWork));
    }

    /// Bug 2: a timestamp beyond now + 300 s is rejected (future bound checked before MTP).
    #[test]
    fn store_unvalidated_block_rejects_future_timestamp() {
        let tmp = TempDb::new("future_timestamp");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let now = unix_now();
        let future_ts = now.saturating_add(MAX_FUTURE_BLOCK_TIME_SECS) + 1;
        let expected_target =
            next_target(&genesis.header.target, genesis.header.timestamp, future_ts);
        let mut block = Block::new(
            1,
            1,
            genesis.hash(),
            future_ts,
            expected_target,
            0,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        assert!(grind_nonce(&mut block.header, 0, 10_000_000), "devnet PoW is trivial");
        let err = storage.store_unvalidated_block(&block).unwrap_err();
        assert!(matches!(
            err,
            StorageError::TimestampTooFarInFuture { timestamp, .. } if timestamp == future_ts
        ));
    }

    /// Bug 2: a valid side-chain block is stored and findable via `get_block_by_hash_direct`
    /// even though it is not on the best chain (not indexed in `BLOCKS_BY_HEIGHT`).
    #[test]
    fn store_unvalidated_block_stores_valid_side_chain_block() {
        let tmp = TempDb::new("valid_sidechain");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        let s1 = reorg_child(
            &genesis,
            1,
            T0 + 31,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        let hash = s1.hash();
        storage.store_unvalidated_block(&s1).unwrap();
        // Stored in BLOCKS_BY_HASH (findable as a parent) but tip is unchanged.
        assert!(storage.get_block_by_hash_direct(&hash).unwrap().is_some());
        assert_eq!(storage.tip_height().unwrap(), Some(0));
    }

    /// Bug 2: the side-chain cap prunes the oldest unconnected blocks beyond
    /// `MAX_UNCONNECTED_BLOCKS`, keeps the newest, and never prunes best-chain
    /// ancestors. Seeds `UNCONNECTED_BLOCKS` directly (no grinding) so the test is
    /// fast and deterministic.
    #[test]
    fn enforce_unconnected_block_cap_prunes_oldest_protects_best_chain() {
        let tmp = TempDb::new("cap_direct");
        let storage = ChainStorage::open(&tmp.path).unwrap();
        let addr = derive_address(b"miner");
        let (genesis, chain_id) = simple_genesis(&storage, &addr);

        // Best chain: genesis + m1. Both are best-chain ancestors and must be protected.
        let m1 = mined_block(
            &storage,
            1,
            genesis.hash(),
            T0 + 30,
            vec![coinbase_to(&addr, block_subsidy(1), chain_id)],
        );
        storage.apply_block_at(&m1, T0 + 30).unwrap();
        assert_eq!(storage.tip_height().unwrap(), Some(1));

        // Seed `UNCONNECTED_BLOCKS` with MAX_UNCONNECTED_BLOCKS + 2 entries:
        //   old1, old2       -> oldest, not on best chain -> pruned.
        //   filler           -> not on best chain -> some pruned, some retained.
        //   recent           -> newest -> retained.
        //   m1.hash          -> best-chain ancestor -> protected, always retained.
        let mut entries: Vec<([u8; 32], u64)> = Vec::new();
        let mut h = [1u8; 32];
        entries.push((h, 1)); // old1 (oldest)
        h[0] = 2;
        entries.push((h, 2)); // old2
        for i in 3..=(MAX_UNCONNECTED_BLOCKS as u64) {
            let mut k = [0u8; 32];
            k[0] = i as u8;
            k[1] = (i >> 8) as u8;
            entries.push((k, i)); // filler
        }
        let mut recent = [9u8; 32];
        recent[0] = 0xFF;
        entries.push((recent, 100_000)); // recent (newest)
        entries.push((m1.hash(), 1)); // best-chain ancestor (protected)

        // Insert directly into UNCONNECTED_BLOCKS (height as value).
        let write_txn = storage.db.begin_write().unwrap();
        {
            let mut table = write_txn.open_table(UNCONNECTED_BLOCKS).unwrap();
            for (hash, height) in &entries {
                table.insert(hash, height).unwrap();
            }
        }
        write_txn.commit().unwrap();

        let before = count_unconnected(&storage);
        assert_eq!(before, MAX_UNCONNECTED_BLOCKS + 2);

        storage.enforce_unconnected_block_cap().unwrap();

        let after = count_unconnected(&storage);
        assert_eq!(after, MAX_UNCONNECTED_BLOCKS);

        // Oldest non-best-chain entries pruned; newest and best-chain ancestor retained.
        assert!(!contains_unconnected(&storage, &entries[0].0), "old1 pruned");
        assert!(!contains_unconnected(&storage, &entries[1].0), "old2 pruned");
        assert!(contains_unconnected(&storage, &recent), "recent retained");
        assert!(contains_unconnected(&storage, &m1.hash()), "best-chain ancestor retained");
    }

    /// Count entries in `UNCONNECTED_BLOCKS` (test-only accessor).
    fn count_unconnected(storage: &ChainStorage) -> usize {
        let txn = storage.db.begin_read().unwrap();
        let table = txn.open_table(UNCONNECTED_BLOCKS).unwrap();
        table.iter().unwrap().count()
    }

    /// Check whether `hash` is present in `UNCONNECTED_BLOCKS` (test-only accessor).
    fn contains_unconnected(storage: &ChainStorage, hash: &[u8; 32]) -> bool {
        let txn = storage.db.begin_read().unwrap();
        let table = txn.open_table(UNCONNECTED_BLOCKS).unwrap();
        table.get(hash).unwrap().is_some()
    }
}
