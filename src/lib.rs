#![forbid(unsafe_code)]

mod codec;
pub mod discovery;
pub mod node;
pub mod p2p;
pub mod pow;
pub mod rpc;
pub mod storage;
pub mod wallet;
pub mod mcp_wallet;

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use sha3::Sha3_256;
use thiserror::Error;

/// 1 coin = 10^8 base units
pub const COIN_UNIT: u64 = 100_000_000;
/// Hard supply cap: 21,000,000 coins
pub const MAX_SUPPLY_UNITS: u64 = 21_000_000 * COIN_UNIT;
/// Target block interval in seconds
pub const TARGET_BLOCK_TIME_SECS: u64 = 30;
/// Blocks per 30-day month at 30s/block (30 * 86400 / 30 = 86,400)
pub const BLOCKS_PER_MONTH: u64 = 86_400;
/// Number of monthly vesting tranches (12 months)
pub const VESTING_MONTHS: u64 = 12;
/// Number of founder wallets sharing the 10% premine
pub const FOUNDER_WALLET_COUNT: usize = 10;

/// Per-founder genesis unlocked allocation: 42,000 coins (2% total / 10)
pub const FOUNDER_GENESIS_UNLOCKED_UNITS: u64 = 42_000 * COIN_UNIT;
/// Per-founder 12-month vested allocation: 168,000 coins (8% total / 10)
pub const FOUNDER_VESTED_TOTAL_UNITS: u64 = 168_000 * COIN_UNIT;
/// Per-founder monthly unlock tranche: 14,000 coins
pub const FOUNDER_MONTHLY_TRANCHE_UNITS: u64 =
    FOUNDER_VESTED_TOTAL_UNITS / VESTING_MONTHS;

/// Blocks a non-genesis coinbase output must age before it can be spent
/// (spendable once `current_height >= created_height + COINBASE_MATURITY`).
pub const COINBASE_MATURITY: u64 = 100;

/// Finality (fork-choice rule, coordinated network upgrade 2026-12-17): a node never switches to a branch
/// whose fork point is more than `MAX_REORG_DEPTH` blocks below its active tip, i.e. it never
/// undoes more than 100 blocks (~50 min at 30 s blocks). Block validity is unchanged.
pub const MAX_REORG_DEPTH: u64 = 100;

/// Finality is enforced only while the node's active tip is at most this old (2 h). A node
/// whose tip is older (fresh sync, long downtime, stuck node) follows the heaviest chain, as
/// before, so it can catch up and heal by itself.
pub const FINALITY_TIP_MAX_AGE_SECS: u64 = 7_200;

/// Minimum relay fee: 1 base unit per serialized byte of the transaction.
/// This is a **policy** limit (not consensus): `submit_tx` rejects transactions
/// below it with a clear error, but `apply_block_at` still accepts zero-fee
/// transactions in blocks (consensus unchanged).
pub const MIN_RELAY_FEE_PER_BYTE: u64 = 1;

/// Initial per-block subsidy: 2.27864583 coins (227,864,583 base units).
/// With `HALVING_INTERVAL_BLOCKS` this emits just under the 18,900,000-coin public allocation.
pub const INITIAL_BLOCK_SUBSIDY_UNITS: u64 = 227_864_583;
/// Blocks between subsidy halvings (4 years at 30 s/block = 4 * 1,036,800).
pub const HALVING_INTERVAL_BLOCKS: u64 = 4_147_200;

/// Current supported transaction version; any other version is rejected by consensus.
pub const TX_VERSION: u32 = 1;
/// Current supported block header version; any other version is rejected by consensus.
pub const BLOCK_VERSION: u32 = 1;

/// Maximum number of inputs in a single transaction (consensus + mempool DoS bound).
pub const MAX_TX_INPUTS: usize = 4_096;
/// Maximum number of outputs in a single transaction (consensus + mempool DoS bound).
pub const MAX_TX_OUTPUTS: usize = 4_096;
/// Maximum serialized size of a single transaction admitted by consensus (bytes).
pub const MAX_TX_BYTES: usize = 100_000;
/// Maximum number of transactions in a single block, including the coinbase (consensus bound).
pub const MAX_BLOCK_TXS: usize = 5_000;

/// Maximum serialized size of a single block (bytes). Derived from `MAX_BLOCK_TXS` and
/// `MAX_TX_BYTES` plus header/coinbase overhead; used as the P2P frame cap and enforced
/// in consensus validation (`apply_block_at`). Changing this is a consensus change and
/// requires a coordinated network upgrade.
pub const MAX_BLOCK_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

/// Consensus block subsidy at `height`: `INITIAL >> (height / HALVING_INTERVAL)`, 0 after 64 halvings.
/// Height 0 (the founder premine genesis) is exempt from this schedule.
pub fn block_subsidy(height: u64) -> u64 {
    let halvings = height / HALVING_INTERVAL_BLOCKS;
    if halvings >= 64 {
        0
    } else {
        INITIAL_BLOCK_SUBSIDY_UNITS >> halvings
    }
}

pub const ADDRESS_PREFIX: &str = "qtmc1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConsensusError {
    #[error("invalid ML-DSA-65 public key length or encoding")]
    InvalidPublicKey,
    #[error("invalid ML-DSA-65 signature length or encoding")]
    InvalidSignatureEncoding,
    #[error("ML-DSA-65 signature verification failed")]
    SignatureVerificationFailed,
    #[error("signer public key does not match UTXO recipient address")]
    AddressMismatch,
    #[error("transaction chain_id {got:?} does not match this chain's chain_id {expected:?}")]
    TransactionChainIdMismatch {
        expected: [u8; 32],
        got: [u8; 32],
    },
    #[error("UTXO is time-locked until block height {unlock_height} (current: {current_height})")]
    UtxoLocked {
        unlock_height: u64,
        current_height: u64,
    },
    #[error("transaction has no inputs or outputs")]
    EmptyTransaction,
    #[error("output sum exceeds input sum (inflation attempt)")]
    InsufficientInputs,
    #[error("total supply exceeds 21,000,000 hard cap")]
    SupplyCapExceeded,
    #[error("coinbase value {got} exceeds subsidy plus fees {max}")]
    CoinbaseTooLarge { max: u64, got: u64 },
    #[error("invalid recipient address format")]
    InvalidAddress,
    #[error("duplicate input outpoint in transaction")]
    DuplicateInput,
    #[error("unsupported transaction version {got} (expected {expected})")]
    UnsupportedTxVersion { expected: u32, got: u32 },
    #[error("unsupported block version {got} (expected {expected})")]
    UnsupportedBlockVersion { expected: u32, got: u32 },
    #[error("transaction has {got} inputs (maximum {max})")]
    TooManyInputs { got: usize, max: usize },
    #[error("transaction has {got} outputs (maximum {max})")]
    TooManyOutputs { got: usize, max: usize },
    #[error("transaction is {got} bytes (maximum {max})")]
    TransactionTooLarge { got: usize, max: usize },
    #[error("block has {got} transactions (maximum {max})")]
    TooManyBlockTransactions { got: usize, max: usize },
    #[error("block is {got} bytes (maximum {max})")]
    BlockTooLarge { got: usize, max: usize },
    #[error("public key length {got} does not match ML-DSA-65 ({expected} bytes)")]
    InvalidPublicKeyLength { got: usize, expected: usize },
    #[error("signature length {got} does not match ML-DSA-65 ({expected} bytes)")]
    InvalidSignatureLength { got: usize, expected: usize },
    #[error("arithmetic overflow")]
    Overflow,
}

/// Derive the chain identifier from the canonical Block 0 (genesis) hash:
/// `chain_id = SHA-256("QTMC_CHAIN_ID_V1" || genesis_hash)`.
///
/// Every non-genesis transaction binds to this value in its signing preimage and
/// transaction ID, so a transaction signed for one chain cannot be replayed on
/// another chain with a different genesis hash.
pub fn chain_id_from_genesis_hash(genesis_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"QTMC_CHAIN_ID_V1");
    hasher.update(genesis_hash);
    hasher.finalize().into()
}

/// The chain_id used by the genesis (Block 0) transaction. Genesis has no parent
/// chain, so its chain_id is the null value; the real chain_id is derived from
/// the resulting genesis hash and bound into every subsequent transaction.
pub const GENESIS_CHAIN_ID: [u8; 32] = [0u8; 32];

/// Derive a canonical transparent address from an ML-DSA-65 public key:
/// `qtmc1` + first 20 bytes (40 hex chars) of `SHA3-256(public_key)`.
pub fn derive_address(public_key_bytes: &[u8]) -> String {
    let digest = Sha3_256::digest(public_key_bytes);
    let short_hex = hex::encode(&digest[..20]);
    format!("{ADDRESS_PREFIX}{short_hex}")
}

/// Validate address format (`qtmc1` + 40 lowercase hex chars).
pub fn is_valid_address(address: &str) -> bool {
    if let Some(rest) = address.strip_prefix(ADDRESS_PREFIX) {
        rest.len() == 40 && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    } else {
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutPoint {
    pub txid: [u8; 32],
    pub vout: u32,
}

impl OutPoint {
    /// Encode `OutPoint` into a fixed 36-byte key (`txid || vout_be`).
    pub fn to_bytes(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        out[..32].copy_from_slice(&self.txid);
        out[32..36].copy_from_slice(&self.vout.to_be_bytes());
        out
    }

    /// Decode `OutPoint` from a fixed 36-byte key (`txid || vout_be`).
    pub fn from_bytes(bytes: &[u8; 36]) -> Self {
        let mut txid = [0u8; 32];
        txid.copy_from_slice(&bytes[..32]);
        let vout = u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        Self { txid, vout }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxOutput {
    pub value: u64,
    pub address: String,
    /// Consensus lock height (`0` = immediately spendable).
    pub unlock_height: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxInput {
    pub prev_out: OutPoint,
    /// Raw ML-DSA-65 public key (1,952 bytes).
    pub public_key: Vec<u8>,
    /// Raw ML-DSA-65 detached signature (3,309 bytes) over `tx.signing_digest()`.
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transaction {
    pub version: u32,
    /// Chain identifier bound to the canonical Block 0 genesis hash. Prevents
    /// cross-chain replay: a transaction signed for one chain_id is invalid on
    /// any chain with a different genesis hash. Genesis transactions use
    /// `GENESIS_CHAIN_ID` (`[0u8; 32]`); all subsequent transactions use
    /// `chain_id_from_genesis_hash(genesis_hash)`.
    pub chain_id: [u8; 32],
    pub inputs: Vec<TxInput>,
    pub outputs: Vec<TxOutput>,
}

impl Transaction {
    /// Deterministic SHA-256 digest of chain_id, inputs (excluding signatures) and outputs.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"QTMC_TX_V1");
        hasher.update(self.chain_id);
        hasher.update(self.version.to_le_bytes());
        hasher.update((self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            hasher.update(input.prev_out.txid);
            hasher.update(input.prev_out.vout.to_le_bytes());
            hasher.update((input.public_key.len() as u32).to_le_bytes());
            hasher.update(&input.public_key);
        }
        hasher.update((self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            hasher.update(out.value.to_le_bytes());
            hasher.update((out.address.len() as u32).to_le_bytes());
            hasher.update(out.address.as_bytes());
            hasher.update(out.unlock_height.to_le_bytes());
        }
        hasher.finalize().into()
    }

    /// Deterministic SHA-256 transaction ID committing to chain_id, all inputs (including signatures) and outputs.
    pub fn txid(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"QTMC_TXID_V1");
        hasher.update(self.chain_id);
        hasher.update(self.version.to_le_bytes());
        hasher.update((self.inputs.len() as u32).to_le_bytes());
        for input in &self.inputs {
            hasher.update(input.prev_out.txid);
            hasher.update(input.prev_out.vout.to_le_bytes());
            hasher.update((input.public_key.len() as u32).to_le_bytes());
            hasher.update(&input.public_key);
            hasher.update((input.signature.len() as u32).to_le_bytes());
            hasher.update(&input.signature);
        }
        hasher.update((self.outputs.len() as u32).to_le_bytes());
        for out in &self.outputs {
            hasher.update(out.value.to_le_bytes());
            hasher.update((out.address.len() as u32).to_le_bytes());
            hasher.update(out.address.as_bytes());
            hasher.update(out.unlock_height.to_le_bytes());
        }
        hasher.finalize().into()
    }

    /// Identifier under which a coinbase's outputs enter the UTXO set.
    ///
    /// A coinbase has no inputs, so two blocks paying the same address the same amount would
    /// otherwise share a `txid` and overwrite each other's outputs. For `height > 0` the
    /// outpoint id commits to the block height; genesis (height 0) keeps the plain `txid()`.
    pub fn coinbase_txid(&self, height: u64) -> [u8; 32] {
        let txid = self.txid();
        if height == 0 {
            return txid;
        }
        let mut hasher = Sha256::new();
        hasher.update(b"QTMC_COINBASE_V1");
        hasher.update(height.to_le_bytes());
        hasher.update(txid);
        hasher.finalize().into()
    }

    /// Approximate serialized byte size of the transaction, used for mempool
    /// resource accounting. Matches the on-the-wire JSON field layout.
    pub fn serialized_size(&self) -> usize {
        let mut size: usize = 0;
        // version (u32) + chain_id (32 bytes)
        size += 4 + 32;
        // inputs count (u32)
        size += 4;
        for input in &self.inputs {
            size += 32; // prev_out.txid
            size += 4;  // prev_out.vout
            size += 4;  // public_key length
            size += input.public_key.len();
            size += 4;  // signature length
            size += input.signature.len();
        }
        // outputs count (u32)
        size += 4;
        for out in &self.outputs {
            size += 8;  // value
            size += 4;  // address length
            size += out.address.len();
            size += 8;  // unlock_height
        }
        size
    }
}

/// Deterministic SHA-256 Merkle root over transaction IDs.
///
/// A level with an odd number of entries repeats its last one, so different transaction
/// lists can share a root. Use [`merkle_root_and_mutation`] to detect such a list.
pub fn compute_merkle_root(transactions: &[Transaction]) -> [u8; 32] {
    merkle_root_and_mutation(transactions).0
}

/// Merkle root, and whether the list repeats transactions in a way that leaves the root
/// unchanged (two equal entries paired at any level, as in Bitcoin's CVE-2012-2459).
///
/// Such a list has the same root, and so the same block hash, as the genuine shorter list:
/// `[c, a, b, b]` and `[c, a, b]`. It is never valid (it spends the same inputs twice), but
/// its hash must not be remembered as invalid, because the genuine block has that hash too.
pub fn merkle_root_and_mutation(transactions: &[Transaction]) -> ([u8; 32], bool) {
    if transactions.is_empty() {
        return ([0u8; 32], false);
    }
    let mut mutated = false;

    let mut level: Vec<[u8; 32]> = transactions.iter().map(Transaction::txid).collect();
    while level.len() > 1 {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            mutated |= pair.len() == 2 && pair[0] == pair[1];
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut hasher = Sha256::new();
            hasher.update(b"QTMC_MERKLE_V1");
            hasher.update(left);
            hasher.update(right);
            next_level.push(hasher.finalize().into());
        }
        level = next_level;
    }
    (level[0], mutated)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: u32,
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub merkle_root: [u8; 32],
    pub timestamp: u64,
    /// 256-bit big-endian proof-of-work target (`pow_hash <= target`).
    pub target: [u8; 32],
    pub nonce: u64,
}

impl BlockHeader {
    /// Deterministic SHA-256 block id (header hash). Fixed-width little-endian fields.
    pub fn hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"QTMC_BLOCK_V2");
        hasher.update(self.version.to_le_bytes());
        hasher.update(self.height.to_le_bytes());
        hasher.update(self.prev_hash);
        hasher.update(self.merkle_root);
        hasher.update(self.timestamp.to_le_bytes());
        hasher.update(self.target);
        hasher.update(self.nonce.to_le_bytes());
        hasher.finalize().into()
    }

    /// SHA3-256 proof-of-work hash over the same fixed-width fields (domain-separated).
    pub fn pow_hash(&self) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(b"QTMC_POW_V1");
        hasher.update(self.version.to_le_bytes());
        hasher.update(self.height.to_le_bytes());
        hasher.update(self.prev_hash);
        hasher.update(self.merkle_root);
        hasher.update(self.timestamp.to_le_bytes());
        hasher.update(self.target);
        hasher.update(self.nonce.to_le_bytes());
        hasher.finalize().into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Block {
    pub header: BlockHeader,
    pub transactions: Vec<Transaction>,
}

impl Block {
    /// Construct a block with its deterministic Merkle root computed from `transactions`.
    pub fn new(
        version: u32,
        height: u64,
        prev_hash: [u8; 32],
        timestamp: u64,
        target: [u8; 32],
        nonce: u64,
        transactions: Vec<Transaction>,
    ) -> Self {
        let merkle_root = compute_merkle_root(&transactions);
        Self {
            header: BlockHeader {
                version,
                height,
                prev_hash,
                merkle_root,
                timestamp,
                target,
                nonce,
            },
            transactions,
        }
    }

    pub fn hash(&self) -> [u8; 32] {
        self.header.hash()
    }
}

/// Verify a single spend against its referenced UTXO at `current_height`.
/// Pre-filters cheap structural & vesting checks BEFORE running lattice verification.
pub fn validate_spend(
    utxo: &TxOutput,
    input: &TxInput,
    signing_digest: &[u8; 32],
    current_height: u64,
) -> Result<(), ConsensusError> {
    // 1. Cheap check: consensus vesting height
    if current_height < utxo.unlock_height {
        return Err(ConsensusError::UtxoLocked {
            unlock_height: utxo.unlock_height,
            current_height,
        });
    }

    // 2. Cheap check: public key hashes to UTXO recipient address
    if derive_address(&input.public_key) != utxo.address {
        return Err(ConsensusError::AddressMismatch);
    }

    // 3. Expensive check: FIPS 204 ML-DSA-65 signature verification
    let pk_arr: [u8; ml_dsa_65::PK_LEN] = input
        .public_key
        .as_slice()
        .try_into()
        .map_err(|_| ConsensusError::InvalidPublicKey)?;
    let sig_arr: [u8; ml_dsa_65::SIG_LEN] = input
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| ConsensusError::InvalidSignatureEncoding)?;

    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| ConsensusError::InvalidPublicKey)?;

    if !pk.verify(signing_digest, &sig_arr, &[]) {
        return Err(ConsensusError::SignatureVerificationFailed);
    }

    Ok(())
}

/// Build the deterministic Genesis Block (Block 0) outputs for all 10 founder addresses.
/// Produces 13 outputs per founder: 1 immediately unlocked (`42,000`) + 12 monthly vested (`14,000` each).
pub fn build_genesis_founder_outputs(
    founder_addresses: &[String; FOUNDER_WALLET_COUNT],
) -> Result<Vec<TxOutput>, ConsensusError> {
    let mut outputs = Vec::with_capacity(FOUNDER_WALLET_COUNT * 13);
    let mut total_minted: u64 = 0;

    for addr in founder_addresses {
        // 2% unlocked tranche at Block 0
        outputs.push(TxOutput {
            value: FOUNDER_GENESIS_UNLOCKED_UNITS,
            address: addr.clone(),
            unlock_height: 0,
        });
        total_minted = total_minted
            .checked_add(FOUNDER_GENESIS_UNLOCKED_UNITS)
            .ok_or(ConsensusError::Overflow)?;

        // 8% vested linearly over 12 months (1 tranche every 86,400 blocks)
        for month in 1..=VESTING_MONTHS {
            outputs.push(TxOutput {
                value: FOUNDER_MONTHLY_TRANCHE_UNITS,
                address: addr.clone(),
                unlock_height: month * BLOCKS_PER_MONTH,
            });
            total_minted = total_minted
                .checked_add(FOUNDER_MONTHLY_TRANCHE_UNITS)
                .ok_or(ConsensusError::Overflow)?;
        }
    }

    if total_minted > MAX_SUPPLY_UNITS {
        return Err(ConsensusError::SupplyCapExceeded);
    }

    Ok(outputs)
}

/// Build the canonical Genesis Block (Block 0) from the founder addresses, a fixed
/// timestamp, and the network genesis target.
///
/// This is shared between the embedded mainnet genesis bootstrap (used on mainnet
/// startup without a manifest) and the explicit `--bootstrap-genesis` / `--genesis-manifest`
/// path, so every code path produces the identical Block 0 hash.
pub fn build_genesis_block(
    founder_addresses: &[String; FOUNDER_WALLET_COUNT],
    timestamp: u64,
    target: [u8; 32],
) -> Result<Block, ConsensusError> {
    let outputs = build_genesis_founder_outputs(founder_addresses)?;
    let genesis_tx = Transaction {
        version: 1,
        chain_id: GENESIS_CHAIN_ID,
        inputs: vec![],
        outputs,
    };
    Ok(Block::new(
        1,
        0,
        [0u8; 32],
        timestamp,
        target,
        0,
        vec![genesis_tx],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::Signer;

    #[test]
    fn genesis_premine_matches_exact_tokenomics() {
        let mut addrs: [String; FOUNDER_WALLET_COUNT] = Default::default();
        for (i, slot) in addrs.iter_mut().enumerate() {
            *slot = derive_address(format!("founder-seed-{i}").as_bytes());
            assert!(is_valid_address(slot));
        }

        let outputs = build_genesis_founder_outputs(&addrs).expect("genesis outputs valid");
        assert_eq!(outputs.len(), 130);

        let total_units: u64 = outputs.iter().map(|o| o.value).sum();
        assert_eq!(total_units, 2_100_000 * COIN_UNIT);

        let unlocked_at_zero: u64 = outputs
            .iter()
            .filter(|o| o.unlock_height == 0)
            .map(|o| o.value)
            .sum();
        assert_eq!(unlocked_at_zero, 420_000 * COIN_UNIT);
    }

    #[test]
    fn ml_dsa_65_sign_verify_and_vesting_boundary() {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen succeeds");
        let pk_bytes = pk.into_bytes().to_vec();
        let addr = derive_address(&pk_bytes);

        let unlock_h = BLOCKS_PER_MONTH; // Month 1 unlock = block 86,400
        let utxo = TxOutput {
            value: FOUNDER_MONTHLY_TRANCHE_UNITS,
            address: addr.clone(),
            unlock_height: unlock_h,
        };

        let mut tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![TxInput {
                prev_out: OutPoint {
                    txid: [1u8; 32],
                    vout: 1,
                },
                public_key: pk_bytes,
                signature: vec![],
            }],
            outputs: vec![TxOutput {
                value: FOUNDER_MONTHLY_TRANCHE_UNITS,
                address: addr,
                unlock_height: 0,
            }],
        };

        let digest = tx.signing_digest();
        let sig = sk.try_sign(&digest, &[]).expect("signing succeeds");
        tx.inputs[0].signature = sig.to_vec();

        // 1 block before unlock height -> MUST FAIL
        let err = validate_spend(&utxo, &tx.inputs[0], &digest, unlock_h - 1).unwrap_err();
        assert_eq!(
            err,
            ConsensusError::UtxoLocked {
                unlock_height: unlock_h,
                current_height: unlock_h - 1,
            }
        );

        // At exact unlock height -> MUST PASS
        assert!(validate_spend(&utxo, &tx.inputs[0], &digest, unlock_h).is_ok());

        // Tampered digest -> MUST FAIL
        let mut bad_digest = digest;
        bad_digest[0] ^= 0xff;
        assert_eq!(
            validate_spend(&utxo, &tx.inputs[0], &bad_digest, unlock_h).unwrap_err(),
            ConsensusError::SignatureVerificationFailed
        );
    }

    #[test]
    fn subsidy_halving_boundaries() {
        assert_eq!(block_subsidy(1), 227_864_583);
        assert_eq!(block_subsidy(HALVING_INTERVAL_BLOCKS - 1), 227_864_583);
        assert_eq!(block_subsidy(HALVING_INTERVAL_BLOCKS), 227_864_583 >> 1);
        assert_eq!(block_subsidy(2 * HALVING_INTERVAL_BLOCKS - 1), 227_864_583 >> 1);
        assert_eq!(block_subsidy(2 * HALVING_INTERVAL_BLOCKS), 227_864_583 >> 2);
        assert_eq!(block_subsidy(63 * HALVING_INTERVAL_BLOCKS), 227_864_583 >> 63);
        assert_eq!(block_subsidy(64 * HALVING_INTERVAL_BLOCKS - 1), 227_864_583 >> 63);
        assert_eq!(block_subsidy(64 * HALVING_INTERVAL_BLOCKS), 0);
        assert_eq!(block_subsidy(u64::MAX), 0);
    }

    #[test]
    fn total_emission_fits_public_allocation_and_supply_cap() {
        assert_eq!(HALVING_INTERVAL_BLOCKS, 4 * VESTING_BLOCKS_12M_FOR_TEST);
        let mut total: u128 = 0;
        for era in 0..64u64 {
            total += (block_subsidy(era * HALVING_INTERVAL_BLOCKS) as u128)
                * (HALVING_INTERVAL_BLOCKS as u128);
        }
        let public_cap = 18_900_000u128 * COIN_UNIT as u128;
        assert!(total <= public_cap, "emission {total} exceeds 18.9M coins");
        // Within 0.001 coin-per-block-era rounding of the 18.9M target.
        assert!(public_cap - total < 10_000_000 * COIN_UNIT as u128 / 1_000);
        let premine = 2_100_000u128 * COIN_UNIT as u128;
        assert!(premine + total <= MAX_SUPPLY_UNITS as u128);
    }

    const VESTING_BLOCKS_12M_FOR_TEST: u64 = 1_036_800;

    #[test]
    fn chain_id_from_genesis_hash_is_deterministic() {
        let genesis_hash = [42u8; 32];
        let id1 = chain_id_from_genesis_hash(&genesis_hash);
        let id2 = chain_id_from_genesis_hash(&genesis_hash);
        assert_eq!(id1, id2);
        assert_ne!(id1, GENESIS_CHAIN_ID);

        // Different genesis hashes produce different chain_ids.
        let other_hash = [43u8; 32];
        assert_ne!(chain_id_from_genesis_hash(&genesis_hash), chain_id_from_genesis_hash(&other_hash));
    }

    #[test]
    fn signing_digest_and_txid_commit_to_chain_id() {
        let (pk, sk) = ml_dsa_65::try_keygen().expect("keygen succeeds");
        let pk_bytes = pk.into_bytes().to_vec();

        let make_tx = |chain_id: [u8; 32]| Transaction {
            version: 1,
            chain_id,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: [1u8; 32], vout: 0 },
                public_key: pk_bytes.clone(),
                signature: vec![],
            }],
            outputs: vec![TxOutput {
                value: 100 * COIN_UNIT,
                address: derive_address(&pk_bytes),
                unlock_height: 0,
            }],
        };

        let tx_a = make_tx([1u8; 32]);
        let tx_b = make_tx([2u8; 32]);

        // Different chain_ids produce different signing digests.
        assert_ne!(tx_a.signing_digest(), tx_b.signing_digest());

        // Same chain_id produces identical digests.
        assert_eq!(tx_a.signing_digest(), make_tx([1u8; 32]).signing_digest());

        // txid also commits to chain_id.
        assert_ne!(tx_a.txid(), tx_b.txid());
        assert_eq!(tx_a.txid(), make_tx([1u8; 32]).txid());

        // Signing with chain_id A then verifying against chain_id B's digest fails.
        let digest_a = tx_a.signing_digest();
        let sig = sk.try_sign(&digest_a, &[]).expect("signing succeeds");
        let mut tx_a_signed = tx_a.clone();
        tx_a_signed.inputs[0].signature = sig.to_vec();

        let valid_digest = tx_a_signed.signing_digest();
        assert_eq!(digest_a, valid_digest);

        let wrong_chain_tx = make_tx([2u8; 32]);
        assert_ne!(wrong_chain_tx.signing_digest(), valid_digest);
    }

    #[test]
    fn serialized_size_is_deterministic() {
        let (pk, _sk) = ml_dsa_65::try_keygen().expect("keygen succeeds");
        let pk_bytes = pk.into_bytes().to_vec();
        let addr = derive_address(&pk_bytes);

        let tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: [1u8; 32], vout: 0 },
                public_key: pk_bytes.clone(),
                signature: vec![0u8; ml_dsa_65::SIG_LEN],
            }],
            outputs: vec![TxOutput {
                value: 100 * COIN_UNIT,
                address: addr,
                unlock_height: 0,
            }],
        };

        let size1 = tx.serialized_size();
        let size2 = tx.serialized_size();
        assert_eq!(size1, size2, "serialized_size must be deterministic");
        assert!(size1 > 0, "serialized_size must be non-zero");
    }

    #[test]
    fn serialized_size_accounts_for_all_fields() {
        let (pk, _sk) = ml_dsa_65::try_keygen().expect("keygen succeeds");
        let pk_bytes = pk.into_bytes().to_vec();
        let addr = derive_address(&pk_bytes);

        // One input with full-length PK and signature, one output.
        let tx = Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs: vec![TxInput {
                prev_out: OutPoint { txid: [2u8; 32], vout: 3 },
                public_key: pk_bytes,
                signature: vec![0u8; ml_dsa_65::SIG_LEN],
            }],
            outputs: vec![TxOutput {
                value: 50 * COIN_UNIT,
                address: addr.clone(),
                unlock_height: 42,
            }],
        };

        let expected: usize = 4 // version
            + 32 // chain_id
            + 4 // inputs len
            + (32 + 4 + 4 + ml_dsa_65::PK_LEN + 4 + ml_dsa_65::SIG_LEN) // one input
            + 4 // outputs len
            + (8 + 4 + addr.len() + 8); // one output
        assert_eq!(tx.serialized_size(), expected);

        // Adding an output increases size by its encoded fields.
        let mut tx2 = tx.clone();
        tx2.outputs.push(TxOutput {
            value: 25 * COIN_UNIT,
            address: addr.clone(),
            unlock_height: 0,
        });
        assert_eq!(
            tx2.serialized_size(),
            expected + 8 + 4 + addr.len() + 8
        );
    }

    #[test]
    fn consensus_bounds_constants_are_non_zero() {
        const {
            assert!(TX_VERSION > 0);
            assert!(BLOCK_VERSION > 0);
            assert!(MAX_TX_INPUTS > 0);
            assert!(MAX_TX_OUTPUTS > 0);
            assert!(MAX_TX_BYTES > 0);
            assert!(MAX_BLOCK_TXS > 0);
            assert!(MAX_TX_BYTES >= ml_dsa_65::PK_LEN + ml_dsa_65::SIG_LEN);
        }
    }

    /// Repeating the tail of an odd level keeps the root (CVE-2012-2459): each such copy is
    /// flagged, and no list of distinct transactions is.
    #[test]
    fn merkle_mutation_is_detected_at_every_level() {
        let tx = |n: u32| Transaction { version: n, chain_id: [0; 32], inputs: vec![], outputs: vec![] };
        for n in 1..=33u32 {
            let txs: Vec<Transaction> = (0..n).map(tx).collect();
            let (root, mutated) = merkle_root_and_mutation(&txs);
            assert_eq!(root, compute_merkle_root(&txs));
            assert!(!mutated, "{n} distinct transactions");
            for tail in 1..=n as usize {
                let mut copy = txs.clone();
                copy.extend_from_slice(&txs[txs.len() - tail..]);
                let (copy_root, copy_mutated) = merkle_root_and_mutation(&copy);
                if copy_root == root {
                    assert!(copy_mutated, "{n} transactions, last {tail} repeated");
                }
            }
        }
        // Pinned cases: odd leaf level, and odd level above the leaves.
        for (n, tail) in [(3usize, 1usize), (6, 2), (12, 4)] {
            let txs: Vec<Transaction> = (0..n as u32).map(tx).collect();
            let mut copy = txs.clone();
            copy.extend_from_slice(&txs[n - tail..]);
            assert_eq!(merkle_root_and_mutation(&copy), (compute_merkle_root(&txs), true));
        }
    }
}
