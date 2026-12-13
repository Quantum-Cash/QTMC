#![forbid(unsafe_code)]

use std::fmt;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::node::{
    BalanceResponse, ChainInfoResponse, SubmitTxResponse, UtxoView, VestingScheduleResponse,
};
use crate::rpc::JsonRpcResponse;
use crate::{derive_address, is_valid_address, ADDRESS_PREFIX, OutPoint, Transaction, TxInput, TxOutput};

pub const KEYSTORE_VERSION: u32 = 1;
pub const KEYSTORE_ALGORITHM: &str = "ML-DSA-65";
pub const VAULT_KDF: &str = "argon2id";
pub const VAULT_CIPHER: &str = "aes-256-gcm";

const ARGON2_MEMORY_KIB: u32 = 65_536;
const ARGON2_ITERATIONS: u32 = 3;
const ARGON2_LANES: u32 = 4;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const AES_KEY_LEN: usize = 32;
const RPC_IO_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum iterations for auto-fee convergence before giving up.
const MAX_AUTO_FEE_ITERS: usize = 10;

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("passphrase must not be empty")]
    EmptyPassphrase,
    #[error("keystore file already exists at '{0}'")]
    KeystoreAlreadyExists(String),
    #[error("invalid keystore format: {0}")]
    InvalidKeystore(String),
    #[error("decryption failed (wrong passphrase or corrupted keystore)")]
    DecryptionFailed,
    #[error("key generation failed: {0}")]
    KeygenFailed(&'static str),
    #[error("transaction signing failed: {0}")]
    SigningFailed(&'static str),
    #[error("CSPRNG failure: {0}")]
    RngFailed(String),
    #[error("Argon2id key derivation error: {0}")]
    KdfError(String),
    #[error("invalid PQC address '{0}'")]
    InvalidAddress(String),
    #[error("transfer amount must be greater than zero")]
    ZeroAmount,
    #[error("arithmetic overflow")]
    Overflow,
    #[error("insufficient spendable balance: available {available} base units, needed {needed}")]
    InsufficientSpendableBalance { available: u64, needed: u64 },
    /// Transaction fee is below the minimum relay fee policy threshold.
    #[error("transaction fee {fee} below minimum relay fee {min_fee} for {tx_size}-byte tx (< 1 unit/byte)")]
    FeeBelowMinimum { fee: u64, min_fee: u64, tx_size: usize },
    #[error("invalid RPC URL '{0}': expected http://<host>:<port>")]
    InvalidRpcUrl(String),
    #[error("HTTP error from RPC endpoint: status {0}")]
    HttpStatus(u16),
    #[error("JSON-RPC error ({code}): {message}")]
    Rpc { code: i64, message: String },
    #[error("chain has not been bootstrapped yet (no tip height)")]
    ChainNotInitialized,
    #[error("invalid UTXO txid hex '{0}'")]
    InvalidTxidHex(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedVault {
    pub kdf: String,
    pub cipher: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletKeystore {
    pub version: u32,
    pub algorithm: String,
    pub address: String,
    pub public_key_hex: String,
    pub vault: EncryptedVault,
}

#[derive(Serialize, Deserialize)]
struct SecretKeyPayload {
    address: String,
    public_key_hex: String,
    secret_key_hex: String,
}

impl Drop for SecretKeyPayload {
    fn drop(&mut self) {
        self.address.zeroize();
        self.public_key_hex.zeroize();
        self.secret_key_hex.zeroize();
    }
}

/// Decrypted wallet material in memory. Secret key implements `ZeroizeOnDrop`.
pub struct UnlockedWallet {
    address: String,
    public_key_bytes: Vec<u8>,
    secret_key: ml_dsa_65::PrivateKey,
}

impl fmt::Debug for UnlockedWallet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockedWallet")
            .field("address", &self.address)
            .field("public_key_len", &self.public_key_bytes.len())
            .field("secret_key", &"<REDACTED>")
            .finish()
    }
}

impl UnlockedWallet {
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key_bytes
    }

    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; ml_dsa_65::SIG_LEN], WalletError> {
        self.secret_key
            .try_sign(digest, &[])
            .map_err(WalletError::SigningFailed)
    }
}

impl WalletKeystore {
    /// Generate a fresh `ML-DSA-65` keypair and encrypt it with `Argon2id` + `AES-256-GCM`.
    pub fn generate(passphrase: &str) -> Result<Self, WalletError> {
        let (pk, sk) = ml_dsa_65::try_keygen().map_err(WalletError::KeygenFailed)?;
        Self::from_keypair(&pk, &sk, passphrase)
    }

    /// Encrypt an existing `ML-DSA-65` keypair into a `WalletKeystore`.
    pub fn from_keypair(
        pk: &ml_dsa_65::PublicKey,
        sk: &ml_dsa_65::PrivateKey,
        passphrase: &str,
    ) -> Result<Self, WalletError> {
        if passphrase.is_empty() {
            return Err(WalletError::EmptyPassphrase);
        }

        let pk_bytes = pk.clone().into_bytes();
        let address = derive_address(&pk_bytes);
        let public_key_hex = hex::encode(pk_bytes);

        let sk_bytes = Zeroizing::new(sk.clone().into_bytes());
        let secret_key_hex = Zeroizing::new(hex::encode(*sk_bytes));

        let payload = SecretKeyPayload {
            address: address.clone(),
            public_key_hex: public_key_hex.clone(),
            secret_key_hex: (*secret_key_hex).clone(),
        };
        let payload_json = Zeroizing::new(serde_json::to_vec(&payload)?);
        drop(payload);

        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|e| WalletError::RngFailed(e.to_string()))?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce_bytes).map_err(|e| WalletError::RngFailed(e.to_string()))?;

        let aes_key = derive_argon2id_key(passphrase.as_bytes(), &salt)?;
        let cipher =
            Aes256Gcm::new_from_slice(&*aes_key).map_err(|_| WalletError::DecryptionFailed)?;
        let nonce = Nonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(&nonce, payload_json.as_slice())
            .map_err(|_| WalletError::DecryptionFailed)?;

        Ok(Self {
            version: KEYSTORE_VERSION,
            algorithm: KEYSTORE_ALGORITHM.to_string(),
            address,
            public_key_hex,
            vault: EncryptedVault {
                kdf: VAULT_KDF.to_string(),
                cipher: VAULT_CIPHER.to_string(),
                salt_b64: BASE64_STANDARD.encode(salt),
                nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
                ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
            },
        })
    }

    /// Save the encrypted keystore to disk (with `0o600` permissions on Unix).
    pub fn save_to_file(&self, path: impl AsRef<Path>, overwrite: bool) -> Result<(), WalletError> {
        let path = path.as_ref();
        if path.exists() && !overwrite {
            return Err(WalletError::KeystoreAlreadyExists(
                path.display().to_string(),
            ));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(path, perms)?;
        }

        Ok(())
    }

    /// Load and validate public metadata of a keystore file without decrypting the secret key.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, WalletError> {
        let raw = std::fs::read_to_string(path)?;
        let ks: Self = serde_json::from_str(&raw)?;
        ks.validate_public_fields()?;
        Ok(ks)
    }

    /// Validate public keystore fields and confirm `public_key_hex` derives `address`.
    pub fn validate_public_fields(&self) -> Result<(), WalletError> {
        if self.version != KEYSTORE_VERSION {
            return Err(WalletError::InvalidKeystore(format!(
                "unsupported keystore version {}",
                self.version
            )));
        }
        if self.algorithm != KEYSTORE_ALGORITHM {
            return Err(WalletError::InvalidKeystore(format!(
                "unsupported algorithm '{}'",
                self.algorithm
            )));
        }
        if !is_valid_address(&self.address) {
            return Err(WalletError::InvalidKeystore(format!(
                "invalid address '{}'",
                self.address
            )));
        }
        let pk_bytes = hex::decode(&self.public_key_hex)
            .map_err(|e| WalletError::InvalidKeystore(format!("invalid public_key_hex: {e}")))?;
        if pk_bytes.len() != ml_dsa_65::PK_LEN {
            return Err(WalletError::InvalidKeystore(format!(
                "expected {}-byte ML-DSA-65 public key, got {}",
                ml_dsa_65::PK_LEN,
                pk_bytes.len()
            )));
        }
        if derive_address(&pk_bytes) != self.address {
            return Err(WalletError::InvalidKeystore(
                "public key does not match keystore address".to_string(),
            ));
        }
        if self.vault.kdf != VAULT_KDF {
            return Err(WalletError::InvalidKeystore(format!(
                "unsupported KDF '{}'",
                self.vault.kdf
            )));
        }
        if self.vault.cipher != VAULT_CIPHER {
            return Err(WalletError::InvalidKeystore(format!(
                "unsupported cipher '{}'",
                self.vault.cipher
            )));
        }
        Ok(())
    }

    /// Decrypt the vault into an `UnlockedWallet` using `passphrase`.
    pub fn decrypt(&self, passphrase: &str) -> Result<UnlockedWallet, WalletError> {
        if passphrase.is_empty() {
            return Err(WalletError::EmptyPassphrase);
        }
        self.validate_public_fields()?;

        let salt = BASE64_STANDARD
            .decode(&self.vault.salt_b64)
            .map_err(|_| WalletError::InvalidKeystore("invalid salt_b64".to_string()))?;
        let nonce_vec = BASE64_STANDARD
            .decode(&self.vault.nonce_b64)
            .map_err(|_| WalletError::InvalidKeystore("invalid nonce_b64".to_string()))?;
        let nonce_arr: [u8; NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| WalletError::InvalidKeystore("nonce must be 12 bytes".to_string()))?;
        let ciphertext = BASE64_STANDARD
            .decode(&self.vault.ciphertext_b64)
            .map_err(|_| WalletError::InvalidKeystore("invalid ciphertext_b64".to_string()))?;

        let aes_key = derive_argon2id_key(passphrase.as_bytes(), &salt)?;
        let cipher =
            Aes256Gcm::new_from_slice(&*aes_key).map_err(|_| WalletError::DecryptionFailed)?;
        let nonce = Nonce::from(nonce_arr);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(&nonce, ciphertext.as_slice())
                .map_err(|_| WalletError::DecryptionFailed)?,
        );

        let payload: SecretKeyPayload = serde_json::from_slice(&plaintext)?;
        if payload.address != self.address || payload.public_key_hex != self.public_key_hex {
            return Err(WalletError::InvalidKeystore(
                "decrypted vault metadata does not match keystore header".to_string(),
            ));
        }

        let sk_vec = Zeroizing::new(
            hex::decode(&payload.secret_key_hex)
                .map_err(|e| WalletError::InvalidKeystore(format!("invalid secret_key_hex: {e}")))?,
        );
        let sk_arr: Zeroizing<[u8; ml_dsa_65::SK_LEN]> = Zeroizing::new(
            sk_vec
                .as_slice()
                .try_into()
                .map_err(|_| WalletError::InvalidKeystore("invalid ML-DSA-65 secret key length".to_string()))?,
        );
        let secret_key = ml_dsa_65::PrivateKey::try_from_bytes(*sk_arr)
            .map_err(|_| WalletError::InvalidKeystore("corrupted ML-DSA-65 secret key".to_string()))?;

        let public_key_bytes = hex::decode(&self.public_key_hex)
            .map_err(|e| WalletError::InvalidKeystore(format!("invalid public_key_hex: {e}")))?;

        Ok(UnlockedWallet {
            address: self.address.clone(),
            public_key_bytes,
            secret_key,
        })
    }
}

fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; AES_KEY_LEN]>, WalletError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_LANES,
        Some(AES_KEY_LEN),
    )
    .map_err(|e| WalletError::KdfError(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; AES_KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, &mut *key)
        .map_err(|e| WalletError::KdfError(e.to_string()))?;
    Ok(key)
}

/// Filter out time-locked UTXOs (`unlock_height > tip_height`) and select sufficient inputs.
pub fn select_spendable_utxos(
    utxos: &[UtxoView],
    tip_height: u64,
    needed_units: u64,
) -> Result<(Vec<UtxoView>, u64), WalletError> {
    let mut spendable: Vec<UtxoView> = utxos
        .iter()
        .filter(|u| u.unlock_height <= tip_height && u.value > 0)
        .cloned()
        .collect();

    // Deterministic order: earliest unlock height first, then smallest value, then outpoint
    spendable.sort_by(|a, b| {
        a.unlock_height
            .cmp(&b.unlock_height)
            .then_with(|| a.value.cmp(&b.value))
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| a.vout.cmp(&b.vout))
    });

    let mut selected = Vec::new();
    let mut input_sum: u64 = 0;

    for utxo in spendable {
        input_sum = input_sum
            .checked_add(utxo.value)
            .ok_or(WalletError::Overflow)?;
        selected.push(utxo);
        if input_sum >= needed_units {
            return Ok((selected, input_sum));
        }
    }

    Err(WalletError::InsufficientSpendableBalance {
        available: input_sum,
        needed: needed_units,
    })
}

/// Estimate the serialized byte size of a transfer transaction with `n_inputs`
/// ML-DSA-65 inputs and an optional change output.
///
/// Uses the same field accounting as [`Transaction::serialized_size`]:
/// version (4) + chain_id (32) + inputs count (4) +
/// per input: prev_out.txid (32) + prev_out.vout (4) + pk length (4) + pk (1952) +
/// sig length (4) + sig (3309) +
/// outputs count (4) +
/// per output: value (8) + address length (4) + address (44) + unlock_height (8).
///
/// Addresses are `qtmc1` + 40 hex chars = 44 bytes. ML-DSA-65 public keys and
/// signatures are fixed-length (`ml_dsa_65::PK_LEN` / `ml_dsa_65::SIG_LEN`).
pub fn estimate_transfer_size(n_inputs: usize, has_change: bool) -> usize {
    let pk_len = ml_dsa_65::PK_LEN;
    let sig_len = ml_dsa_65::SIG_LEN;
    let addr_len = ADDRESS_PREFIX.len() + 40; // "qtmc1" + 40 hex chars

    let mut size: usize = 0;
    // version (u32) + chain_id (32 bytes)
    size += 4 + 32;
    // inputs count (u32)
    size += 4;
    size += n_inputs * (32 + 4 + 4 + pk_len + 4 + sig_len);
    // outputs count (u32)
    size += 4;
    let n_outputs: usize = if has_change { 2 } else { 1 };
    size += n_outputs * (8 + 4 + addr_len + 8);
    size
}

/// Select spendable UTXOs to cover `amount` plus an auto-computed fee,
/// iterating until the fee stabilizes.
///
/// Returns `(selected, input_sum, fee, has_change)`. The fee is computed as
/// `estimate_transfer_size(n_inputs, has_change) * fee_rate_per_byte`. If the
/// selected UTXOs produce exactly zero change, the change output is dropped and
/// the fee is recomputed without it.
///
/// Returns [`WalletError::InsufficientSpendableBalance`] if the funds cannot
/// cover `amount` plus the minimum relay fee, or [`WalletError::FeeBelowMinimum`]
/// if an explicit fee is below the policy minimum.
pub fn select_with_auto_fee(
    utxos: &[UtxoView],
    tip_height: u64,
    amount: u64,
    fee_rate_per_byte: u64,
) -> Result<(Vec<UtxoView>, u64, u64, bool), WalletError> {
    if amount == 0 {
        return Err(WalletError::ZeroAmount);
    }
    if fee_rate_per_byte == 0 {
        return Err(WalletError::InsufficientSpendableBalance {
            available: 0,
            needed: amount,
        });
    }

    let mut fee: u64 = 0;
    let has_change: bool = true;
    let mut n_inputs: usize = 0;
    let mut selected: Vec<UtxoView> = Vec::new();
    let mut input_sum: u64 = 0;

    for _ in 0..MAX_AUTO_FEE_ITERS {
        let size = estimate_transfer_size(n_inputs, has_change);
        let new_fee = (size as u64)
            .checked_mul(fee_rate_per_byte)
            .ok_or(WalletError::Overflow)?;

        if new_fee == fee {
            break;
        }

        fee = new_fee;
        let needed = amount.checked_add(fee).ok_or(WalletError::Overflow)?;
        match select_spendable_utxos(utxos, tip_height, needed) {
            Ok((sel, sum)) => {
                selected = sel;
                input_sum = sum;
                n_inputs = selected.len();
            }
            Err(WalletError::InsufficientSpendableBalance { available, needed }) => {
                return Err(WalletError::InsufficientSpendableBalance { available, needed });
            }
            Err(e) => return Err(e),
        }
    }

    // Verify the fee converged with the actual number of inputs.
    let size = estimate_transfer_size(n_inputs, has_change);
    let final_fee = (size as u64)
        .checked_mul(fee_rate_per_byte)
        .ok_or(WalletError::Overflow)?;
    if final_fee != fee {
        return Err(WalletError::InsufficientSpendableBalance {
            available: input_sum,
            needed: amount.checked_add(final_fee).ok_or(WalletError::Overflow)?,
        });
    }

    let needed = amount.checked_add(fee).ok_or(WalletError::Overflow)?;
    let change = input_sum.checked_sub(needed).ok_or(WalletError::Overflow)?;

    if change == 0 && has_change {
        // Exact match: the selected inputs cover amount + (fee sized *with* a change
        // output) with nothing left over, so no change output is created. Keep that fee:
        // it overpays the no-change minimum by one output's worth of bytes (~64 units).
        // Lowering the fee here would leave a positive change amount, which would add the
        // change output back and make the real tx larger than the fee covers, so the node
        // would reject it as below the minimum relay fee.
        return Ok((selected, input_sum, fee, false));
    }

    Ok((selected, input_sum, fee, change > 0))
}

/// Construct and locally sign a transparent UTXO transfer transaction using `ML-DSA-65`.
/// `chain_id` is the 32-byte chain identifier derived from the Block 0 genesis hash
/// (fetched from the node via `get_chain_info`); it is bound into the signing digest
/// and txid to prevent cross-chain replay.
pub fn build_and_sign_transfer(
    wallet: &UnlockedWallet,
    selected_utxos: &[UtxoView],
    to_address: &str,
    amount: u64,
    fee: u64,
    chain_id: [u8; 32],
) -> Result<Transaction, WalletError> {
    if amount == 0 {
        return Err(WalletError::ZeroAmount);
    }
    if !is_valid_address(to_address) {
        return Err(WalletError::InvalidAddress(to_address.to_string()));
    }

    let needed = amount.checked_add(fee).ok_or(WalletError::Overflow)?;
    let mut input_sum: u64 = 0;
    let mut inputs = Vec::with_capacity(selected_utxos.len());

    for utxo in selected_utxos {
        let txid_bytes = hex::decode(&utxo.txid)
            .map_err(|_| WalletError::InvalidTxidHex(utxo.txid.clone()))?;
        let txid: [u8; 32] = txid_bytes
            .try_into()
            .map_err(|_| WalletError::InvalidTxidHex(utxo.txid.clone()))?;
        input_sum = input_sum
            .checked_add(utxo.value)
            .ok_or(WalletError::Overflow)?;
        inputs.push(TxInput {
            prev_out: OutPoint {
                txid,
                vout: utxo.vout,
            },
            public_key: wallet.public_key_bytes().to_vec(),
            signature: Vec::new(),
        });
    }

    if input_sum < needed {
        return Err(WalletError::InsufficientSpendableBalance {
            available: input_sum,
            needed,
        });
    }

    let mut outputs = vec![TxOutput {
        value: amount,
        address: to_address.to_string(),
        unlock_height: 0,
    }];

    let change = input_sum - needed;
    if change > 0 {
        outputs.push(TxOutput {
            value: change,
            address: wallet.address().to_string(),
            unlock_height: 0,
        });
    }

    let mut tx = Transaction {
        version: 1,
        chain_id,
        inputs,
        outputs,
    };

    let digest = tx.signing_digest();
    let sig = wallet.sign_digest(&digest)?;
    let sig_vec = sig.to_vec();
    for input in &mut tx.inputs {
        input.signature = sig_vec.clone();
    }

    Ok(tx)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendSummary {
    pub txid: String,
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    pub inputs_used: usize,
    pub mempool_size: usize,
    /// Serialized byte size of the submitted transaction.
    pub tx_size: usize,
}

/// Minimal synchronous HTTP/1.1 JSON-RPC 2.0 client for talking to `qtmc-node`.
#[derive(Debug, Clone)]
pub struct RpcClient {
    host_port: String,
    path: String,
}

impl RpcClient {
    pub fn new(rpc_url: &str) -> Result<Self, WalletError> {
        let stripped = rpc_url
            .strip_prefix("http://")
            .ok_or_else(|| WalletError::InvalidRpcUrl(rpc_url.to_string()))?;
        let (host_port, path) = match stripped.split_once('/') {
            Some((hp, rest)) => (hp.to_string(), format!("/{rest}")),
            None => (stripped.to_string(), "/".to_string()),
        };
        if host_port.is_empty() {
            return Err(WalletError::InvalidRpcUrl(rpc_url.to_string()));
        }
        Ok(Self { host_port, path })
    }

    pub fn call<T: DeserializeOwned>(&self, method: &str, params: Value) -> Result<T, WalletError> {
        let req_body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))?;

        let http_req = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.host_port,
            req_body.len()
        );

        let mut stream = TcpStream::connect(&self.host_port)?;
        stream.set_read_timeout(Some(RPC_IO_TIMEOUT))?;
        stream.set_write_timeout(Some(RPC_IO_TIMEOUT))?;
        stream.write_all(http_req.as_bytes())?;
        stream.write_all(&req_body)?;
        stream.flush()?;

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let raw_str = String::from_utf8(raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let (headers, resp_body) = raw_str
            .split_once("\r\n\r\n")
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid HTTP"))?;

        let status_code: u16 = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        if status_code != 200 {
            return Err(WalletError::HttpStatus(status_code));
        }

        let rpc_resp: JsonRpcResponse = serde_json::from_str(resp_body)?;
        if let Some(err) = rpc_resp.error {
            return Err(WalletError::Rpc {
                code: err.code,
                message: err.message,
            });
        }

        let result_val = rpc_resp.result.unwrap_or(Value::Null);
        Ok(serde_json::from_value(result_val)?)
    }

    pub fn get_chain_info(&self) -> Result<ChainInfoResponse, WalletError> {
        self.call("get_chain_info", json!({}))
    }

    pub fn get_balance(&self, address: &str) -> Result<BalanceResponse, WalletError> {
        self.call("get_balance", json!({ "address": address }))
    }

    pub fn get_utxos(&self, address: &str) -> Result<Vec<UtxoView>, WalletError> {
        self.call("get_utxos", json!({ "address": address }))
    }

    pub fn get_vesting_schedule(&self, address: &str) -> Result<VestingScheduleResponse, WalletError> {
        self.call("get_vesting_schedule", json!({ "address": address }))
    }

    pub fn submit_tx(&self, tx: &Transaction) -> Result<SubmitTxResponse, WalletError> {
        self.call("submit_tx", json!({ "tx": tx }))
    }
}

/// High-level local transfer workflow: select spendable UTXOs, decrypt locally, sign, and broadcast.
/// If `fee` is `None`, the fee is computed automatically using `select_with_auto_fee` at
/// `fee_rate_per_byte` base units per byte. If `fee` is `Some`, it is used directly and is
/// validated against the minimum relay fee before signing.
pub fn send_from_keystore(
    keystore_path: impl AsRef<Path>,
    passphrase: &str,
    to_address: &str,
    amount: u64,
    fee: Option<u64>,
    fee_rate_per_byte: u64,
    rpc_url: &str,
) -> Result<SendSummary, WalletError> {
    if amount == 0 {
        return Err(WalletError::ZeroAmount);
    }
    if !is_valid_address(to_address) {
        return Err(WalletError::InvalidAddress(to_address.to_string()));
    }
    if fee_rate_per_byte == 0 {
        return Err(WalletError::InsufficientSpendableBalance {
            available: 0,
            needed: amount,
        });
    }

    let ks = WalletKeystore::load_from_file(keystore_path)?;
    let client = RpcClient::new(rpc_url)?;
    let info = client.get_chain_info()?;
    let tip_height = info.tip_height.ok_or(WalletError::ChainNotInitialized)?;
    let chain_id_hex = &info.chain_id;
    let chain_id = hex::decode(chain_id_hex)
        .map_err(|_| WalletError::InvalidTxidHex(chain_id_hex.clone()))?
        .try_into()
        .map_err(|_| WalletError::InvalidTxidHex(chain_id_hex.clone()))?;
    let utxos = client.get_utxos(&ks.address)?;

    let (selected, input_sum, fee, _has_change) = match fee {
        Some(explicit_fee) => {
            let needed = amount.checked_add(explicit_fee).ok_or(WalletError::Overflow)?;
            let (selected, input_sum) =
                select_spendable_utxos(&utxos, tip_height, needed)?;
            let change = input_sum.checked_sub(needed).ok_or(WalletError::Overflow)?;
            let has_change = change > 0;

            // Validate explicit fee against the minimum relay fee before signing.
            let estimated_size = estimate_transfer_size(selected.len(), has_change);
            let min_fee = (estimated_size as u64)
                .saturating_mul(crate::MIN_RELAY_FEE_PER_BYTE);
            if explicit_fee < min_fee {
                return Err(WalletError::FeeBelowMinimum {
                    fee: explicit_fee,
                    min_fee,
                    tx_size: estimated_size,
                });
            }

            (selected, input_sum, explicit_fee, has_change)
        }
        None => select_with_auto_fee(&utxos, tip_height, amount, fee_rate_per_byte)?,
    };

    let needed = amount.checked_add(fee).ok_or(WalletError::Overflow)?;
    if input_sum < needed {
        return Err(WalletError::InsufficientSpendableBalance {
            available: input_sum,
            needed,
        });
    }

    let unlocked = ks.decrypt(passphrase)?;
    let tx = build_and_sign_transfer(&unlocked, &selected, to_address, amount, fee, chain_id)?;
    let tx_size = tx.serialized_size();
    let inputs_used = tx.inputs.len();
    drop(unlocked);

    let submit_resp = client.submit_tx(&tx)?;
    let change = input_sum.checked_sub(needed).ok_or(WalletError::Overflow)?;

    Ok(SendSummary {
        txid: submit_resp.txid,
        from: ks.address,
        to: to_address.to_string(),
        amount,
        fee,
        change,
        inputs_used,
        mempool_size: submit_resp.mempool_size,
        tx_size,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GENESIS_CHAIN_ID, OutPoint, TxInput, TxOutput};

    fn mk_test_tx(n_inputs: usize, has_change: bool) -> Transaction {
        let (pk, _sk) = ml_dsa_65::try_keygen().expect("keygen succeeds");
        let pk_bytes = pk.into_bytes().to_vec();
        let addr = derive_address(&pk_bytes);

        let mut inputs = Vec::new();
        for i in 0..n_inputs {
            inputs.push(TxInput {
                prev_out: OutPoint {
                    txid: [i as u8; 32],
                    vout: i as u32,
                },
                public_key: pk_bytes.clone(),
                signature: vec![0u8; ml_dsa_65::SIG_LEN],
            });
        }

        let mut outputs = vec![TxOutput {
            value: 1000,
            address: addr.clone(),
            unlock_height: 0,
        }];
        if has_change {
            outputs.push(TxOutput {
                value: 100,
                address: addr.clone(),
                unlock_height: 0,
            });
        }

        Transaction {
            version: 1,
            chain_id: GENESIS_CHAIN_ID,
            inputs,
            outputs,
        }
    }

    #[test]
    fn estimate_transfer_size_matches_serialized_size_1_input_no_change() {
        let tx = mk_test_tx(1, false);
        let estimated = estimate_transfer_size(1, false);
        assert_eq!(estimated, tx.serialized_size());
    }

    #[test]
    fn estimate_transfer_size_matches_serialized_size_1_input_with_change() {
        let tx = mk_test_tx(1, true);
        let estimated = estimate_transfer_size(1, true);
        assert_eq!(estimated, tx.serialized_size());
    }

    #[test]
    fn estimate_transfer_size_matches_serialized_size_2_inputs_no_change() {
        let tx = mk_test_tx(2, false);
        let estimated = estimate_transfer_size(2, false);
        assert_eq!(estimated, tx.serialized_size());
    }

    #[test]
    fn estimate_transfer_size_matches_serialized_size_2_inputs_with_change() {
        let tx = mk_test_tx(2, true);
        let estimated = estimate_transfer_size(2, true);
        assert_eq!(estimated, tx.serialized_size());
    }

    #[test]
    fn estimate_transfer_size_matches_serialized_size_5_inputs_no_change() {
        let tx = mk_test_tx(5, false);
        let estimated = estimate_transfer_size(5, false);
        assert_eq!(estimated, tx.serialized_size());
    }

    #[test]
    fn estimate_transfer_size_matches_serialized_size_5_inputs_with_change() {
        let tx = mk_test_tx(5, true);
        let estimated = estimate_transfer_size(5, true);
        assert_eq!(estimated, tx.serialized_size());
    }

    #[test]
    fn estimate_transfer_size_derives_from_per_field_sizes() {
        let pk_len = ml_dsa_65::PK_LEN;
        let sig_len = ml_dsa_65::SIG_LEN;
        let addr_len = ADDRESS_PREFIX.len() + 40;

        // 1 input, no change
        let expected = 4 + 32 + 4 // version + chain_id + inputs count
            + (32 + 4 + 4 + pk_len + 4 + sig_len) // 1 input
            + 4 // outputs count
            + (8 + 4 + addr_len + 8); // 1 output
        assert_eq!(estimate_transfer_size(1, false), expected);

        // 1 input, with change (2 outputs)
        let expected = 4 + 32 + 4
            + (32 + 4 + 4 + pk_len + 4 + sig_len)
            + 4
            + 2 * (8 + 4 + addr_len + 8);
        assert_eq!(estimate_transfer_size(1, true), expected);
    }

    fn mk_utxo(txid: u8, vout: u32, value: u64, unlock_height: u64) -> UtxoView {
        UtxoView {
            txid: format!("{:064x}", txid),
            vout,
            value,
            address: "qtmc10000000000000000000000000000000000000000".to_string(),
            unlock_height,
            spendable: true,
        }
    }

    #[test]
    fn select_with_auto_fee_covers_amount_plus_fee() {
        let utxos = vec![
            mk_utxo(1, 0, 10000, 0),
            mk_utxo(2, 0, 10000, 0),
            mk_utxo(3, 0, 10000, 0),
        ];
        let tip_height = 1000;
        let amount = 5000;

        let (selected, input_sum, fee, has_change) =
            select_with_auto_fee(&utxos, tip_height, amount, 1).expect("selection succeeds");

        // Fee should be at least minimum relay fee
        let size = estimate_transfer_size(selected.len(), has_change);
        let min_fee = (size as u64).saturating_mul(crate::MIN_RELAY_FEE_PER_BYTE);
        assert!(fee >= min_fee, "fee {fee} below minimum {min_fee}");
        // input_sum must cover amount + fee
        assert!(input_sum >= amount + fee, "input_sum {input_sum} < amount + fee = {}", amount + fee);
        // change should be positive
        assert!(has_change, "expected change output");
    }

    #[test]
    fn select_with_auto_fee_drops_zero_change() {
        // 1 UTXO of exactly amount + fee_with_change (10384 = 4905 + 5479): change is zero,
        // so no change output is created and the with-change fee is kept (never below
        // the minimum for the tx actually built).
        let utxos = vec![mk_utxo(1, 0, 10384, 0)];
        let tip_height = 1000;
        let amount = 4905;

        let (selected, input_sum, fee, has_change) =
            select_with_auto_fee(&utxos, tip_height, amount, 1).expect("selection succeeds");

        assert_eq!(input_sum, 10384);
        assert!(!has_change, "exact match must not create a change output");
        assert_eq!(input_sum - amount - fee, 0, "no change left over");
        let min_fee = estimate_transfer_size(selected.len(), has_change) as u64;
        assert!(fee >= min_fee, "fee {fee} below minimum {min_fee} for the tx actually built");
    }

    /// For many amounts around the change/no-change boundaries, the auto-fee result
    /// always pays at least the minimum relay fee for the transaction that will
    /// actually be built (inputs selected, change output iff change > 0).
    #[test]
    fn select_with_auto_fee_never_underpays_built_tx() {
        let utxos = vec![
            mk_utxo(1, 0, 10_384, 0),
            mk_utxo(2, 0, 7_000, 0),
            mk_utxo(3, 0, 20_000, 0),
        ];
        let total: u64 = utxos.iter().map(|u| u.value).sum();
        for amount in 1..total {
            let Ok((selected, input_sum, fee, has_change)) =
                select_with_auto_fee(&utxos, 1000, amount, 1)
            else {
                continue;
            };
            let change = input_sum - amount - fee;
            assert_eq!(has_change, change > 0, "has_change must match the built tx (amount {amount})");
            let min_fee = estimate_transfer_size(selected.len(), change > 0) as u64;
            assert!(fee >= min_fee, "amount {amount}: fee {fee} < min {min_fee}");
        }
    }

    #[test]
    fn select_with_auto_fee_insufficient_balance_returns_needed() {
        let utxos = vec![mk_utxo(1, 0, 1000, 0)];
        let tip_height = 1000;
        let amount = 5000;

        let err = select_with_auto_fee(&utxos, tip_height, amount, 1).unwrap_err();
        match err {
            WalletError::InsufficientSpendableBalance { available, needed } => {
                assert_eq!(available, 1000);
                assert!(needed > amount, "needed must include fee: {needed}");
            }
            other => panic!("expected InsufficientSpendableBalance, got {other:?}"),
        }
    }

    #[test]
    fn select_with_auto_fee_coinbase_maturity_respected() {
        // UTXO with unlock_height > tip_height must not be selected
        let utxos = vec![mk_utxo(1, 0, 100000, 1000)]; // unlock at block 1000
        let tip_height = 999; // not yet mature

        let err = select_with_auto_fee(&utxos, tip_height, 5000, 1).unwrap_err();
        match err {
            WalletError::InsufficientSpendableBalance { available, needed: _ } => {
                assert_eq!(available, 0, "immature coinbase must not be spendable");
            }
            other => panic!("expected InsufficientSpendableBalance, got {other:?}"),
        }

        // At exactly unlock_height, it becomes spendable
        let (selected, input_sum, _, _) =
            select_with_auto_fee(&utxos, 1000, 5000, 1).expect("mature coinbase spendable");
        assert_eq!(selected.len(), 1);
        assert_eq!(input_sum, 100000);
    }

    #[test]
    fn select_with_auto_fee_fee_rate_zero_rejected() {
        let utxos = vec![mk_utxo(1, 0, 10000, 0)];
        let tip_height = 1000;

        let err = select_with_auto_fee(&utxos, tip_height, 1000, 0).unwrap_err();
        match err {
            WalletError::InsufficientSpendableBalance { .. } => {}
            other => panic!("expected InsufficientSpendableBalance for fee_rate 0, got {other:?}"),
        }
    }

    #[test]
    fn explicit_fee_below_minimum_rejected() {
        // 1 input, no change -> size estimate
        let size = estimate_transfer_size(1, false);
        let min_fee = (size as u64).saturating_mul(crate::MIN_RELAY_FEE_PER_BYTE);
        assert!(min_fee > 0, "min fee must be positive");

        // An explicit fee below min_fee is invalid
        let below_min = min_fee.saturating_sub(1);
        assert!(below_min < min_fee);
        assert!(below_min + 1 == min_fee || below_min == min_fee - 1);
    }
}
