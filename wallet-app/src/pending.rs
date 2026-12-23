//! Payments that were signed here and are not yet safely in the chain.
//!
//! They are saved before they are sent. The app keeps offering them to the network until they
//! are confirmed, also after a restart, because nodes only remember waiting payments in memory.
//! The file holds signed transactions, which are public anyway, and never a key.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use qtmc_node::Transaction;
use serde::{Deserialize, Serialize};

use crate::settings::write_file;

/// After this many confirmations a payment is dropped from the list.
pub const SAFE_CONFIRMATIONS: u64 = qtmc_node::MAX_REORG_DEPTH;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pending {
    pub tx: Transaction,
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub created: u64,
    /// Why the network can no longer accept it, if that is known.
    #[serde(default)]
    pub failed: Option<String>,
    #[serde(skip)]
    pub confirmed_at: Option<u64>,
}

impl Pending {
    pub fn txid(&self) -> [u8; 32] {
        self.tx.txid()
    }
    /// Sent, and neither in a block nor refused.
    pub fn is_waiting(&self) -> bool {
        self.failed.is_none() && self.confirmed_at.is_none()
    }
    /// Coins that come back to the sender.
    pub fn change(&self) -> u64 {
        // Output 0 is the payment; output 1, if any, is the change.
        self.tx.outputs.iter().skip(1).map(|o| o.value).sum()
    }
}

pub struct PendingStore {
    path: PathBuf,
    pub list: Vec<Pending>,
}

impl PendingStore {
    pub fn load(path: &Path) -> Result<Self, String> {
        let list = match std::fs::read(path) {
            Ok(raw) => serde_json::from_slice(&raw)
                .map_err(|e| format!("The list of sent payments ({}) is damaged: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(format!("Cannot read {}: {e}", path.display())),
        };
        Ok(Self { path: path.to_path_buf(), list })
    }

    pub fn save(&self) -> std::io::Result<()> {
        write_file(&self.path, &serde_json::to_vec(&self.list)?)
    }

    /// Coins that waiting payments already use, as (txid hex, output number).
    pub fn used_coins(&self) -> HashSet<(String, u32)> {
        self.list
            .iter()
            .filter(|p| p.is_waiting())
            .flat_map(|p| &p.tx.inputs)
            .map(|i| (hex::encode(i.prev_out.txid), i.prev_out.vout))
            .collect()
    }
}
