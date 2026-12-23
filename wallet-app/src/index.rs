//! Payment index: finds transactions by ID and lists the payments of any address.
//!
//! The node itself only stores blocks and unspent coins. This index is built from the node's
//! active chain and kept in its own file, so it can be deleted and rebuilt at any time.
//!
//! The newest [`TAIL_BLOCKS`] blocks can still be replaced by a competing branch, so they are
//! kept in memory only. Blocks deeper than that are written to disk and never change.

use std::collections::VecDeque;
use std::path::Path;

use qtmc_node::storage::ChainStorage;
use qtmc_node::{derive_address, Block, OutPoint, MAX_REORG_DEPTH};
use redb::{Database, ReadableTable, TableDefinition};

type Hash = [u8; 32];
type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const TXS: TableDefinition<&Hash, (u64, u32)> = TableDefinition::new("txs");
const OUTPUTS: TableDefinition<&[u8; 36], u64> = TableDefinition::new("outputs");
/// Address, height, position in block.
type PaymentKey<'a> = (&'a str, u64, u32);
/// Received, sent, timestamp, txid.
type PaymentRow<'a> = (u64, u64, u64, &'a Hash);
const PAYMENTS: TableDefinition<PaymentKey, PaymentRow> = TableDefinition::new("payments");
/// Always one row: key 0 -> (height, hash) of the newest block on disk.
const STATE: TableDefinition<u8, (u64, &Hash)> = TableDefinition::new("state");

const TAIL_BLOCKS: usize = MAX_REORG_DEPTH as usize + 20;
const COMMIT_BLOCKS: usize = 500;

/// One transaction as seen from one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    pub height: u64,
    pub position: u32,
    pub timestamp: u64,
    pub txid: Hash,
    /// Paid to the address, including its own change.
    pub received: u64,
    /// Coins of the address used by the transaction.
    pub sent: u64,
}

impl Payment {
    /// The first transaction of a block creates new coins for the miner (or the premine).
    pub fn is_new_coins(&self) -> bool {
        self.position == 0
    }
}

struct IndexedBlock {
    height: u64,
    hash: Hash,
    txs: Vec<Hash>,
    outputs: Vec<([u8; 36], u64)>,
    payments: Vec<(String, Payment)>,
}

pub struct PaymentIndex {
    db: Database,
    /// Newest block on disk.
    disk: Option<(u64, Hash)>,
    tail: VecDeque<IndexedBlock>,
    /// [`TAIL_BLOCKS`] and [`COMMIT_BLOCKS`]; smaller in tests.
    keep: usize,
    batch: usize,
}

impl PaymentIndex {
    /// Open the index. A damaged file is replaced, because it only holds derived data.
    pub fn open(path: &Path) -> Res<Self> {
        Self::try_open(path).or_else(|first| {
            if path.exists() && std::fs::remove_file(path).is_ok() {
                Self::try_open(path)
            } else {
                Err(first)
            }
        })
    }

    fn try_open(path: &Path) -> Res<Self> {
        let db = Database::create(path)?;
        let txn = db.begin_write()?;
        let disk = {
            txn.open_table(TXS)?;
            txn.open_table(OUTPUTS)?;
            txn.open_table(PAYMENTS)?;
            let state = txn.open_table(STATE)?;
            let row = state.get(0)?.map(|g| (g.value().0, *g.value().1));
            row
        };
        txn.commit()?;
        Ok(Self { db, disk, tail: VecDeque::new(), keep: TAIL_BLOCKS, batch: COMMIT_BLOCKS })
    }

    /// Height of the newest indexed block.
    pub fn height(&self) -> Option<u64> {
        self.newest().map(|(h, _)| h)
    }

    pub fn newest(&self) -> Option<(u64, Hash)> {
        self.tail.back().map(|b| (b.height, b.hash)).or(self.disk)
    }

    /// Follow the node's active chain, adding at most `max_blocks`. Returns `true` when the
    /// index has reached the tip.
    pub fn update(&mut self, chain: &ChainStorage, max_blocks: usize) -> Res<bool> {
        // Drop blocks that are no longer on the active chain.
        while let Some(last) = self.tail.back() {
            if chain.active_height_of(&last.hash)? == Some(last.height) {
                break;
            }
            self.tail.pop_back();
        }
        if self.tail.is_empty() {
            if let Some((height, hash)) = self.disk {
                if chain.active_height_of(&hash)? != Some(height) {
                    self.clear()?;
                }
            }
        }
        for _ in 0..max_blocks {
            let next = self.height().map_or(0, |h| h + 1);
            let Some(block) = chain.get_block_by_height(next)? else {
                self.flush()?;
                return Ok(true);
            };
            // The node may have switched branches between two reads: start over next time.
            if self.newest().is_some_and(|(_, hash)| hash != block.header.prev_hash) {
                return Ok(false);
            }
            let indexed = self.index_block(&block)?;
            self.tail.push_back(indexed);
            self.flush()?;
        }
        Ok(false)
    }

    fn index_block(&self, block: &Block) -> Res<IndexedBlock> {
        let height = block.header.height;
        let mut out = IndexedBlock {
            height,
            hash: block.hash(),
            txs: Vec::with_capacity(block.transactions.len()),
            outputs: Vec::new(),
            payments: Vec::new(),
        };
        for (position, tx) in block.transactions.iter().enumerate() {
            let position = u32::try_from(position)?;
            let txid = if position == 0 { tx.coinbase_txid(height) } else { tx.txid() };
            let mut parties: Vec<(String, u64, u64)> = Vec::new();
            let mut add = |address: String, received: u64, sent: u64| {
                match parties.iter_mut().find(|p| p.0 == address) {
                    Some(p) => {
                        p.1 = p.1.saturating_add(received);
                        p.2 = p.2.saturating_add(sent);
                    }
                    None => parties.push((address, received, sent)),
                }
            };
            for input in &tx.inputs {
                let key = input.prev_out.to_bytes();
                let value = match out.outputs.iter().find(|o| o.0 == key) {
                    Some(o) => o.1,
                    None => self.output_value(&key)?.ok_or("index is missing a spent coin")?,
                };
                add(derive_address(&input.public_key), 0, value);
            }
            for (vout, output) in tx.outputs.iter().enumerate() {
                let outpoint = OutPoint { txid, vout: u32::try_from(vout)? };
                out.outputs.push((outpoint.to_bytes(), output.value));
                add(output.address.clone(), output.value, 0);
            }
            for (address, received, sent) in parties {
                let timestamp = block.header.timestamp;
                out.payments.push((address, Payment { height, position, timestamp, txid, received, sent }));
            }
            out.txs.push(txid);
        }
        Ok(out)
    }

    /// Once a full batch is waiting, write everything but the newest blocks to disk.
    fn flush(&mut self) -> Res<()> {
        if self.tail.len() < self.keep + self.batch {
            return Ok(());
        }
        let count = self.tail.len() - self.keep;
        let txn = self.db.begin_write()?;
        let mut newest = self.disk;
        {
            let mut txs = txn.open_table(TXS)?;
            let mut outputs = txn.open_table(OUTPUTS)?;
            let mut payments = txn.open_table(PAYMENTS)?;
            for block in self.tail.iter().take(count) {
                for (position, txid) in block.txs.iter().enumerate() {
                    txs.insert(txid, (block.height, u32::try_from(position)?))?;
                }
                for (key, value) in &block.outputs {
                    outputs.insert(key, *value)?;
                }
                for (address, p) in &block.payments {
                    payments.insert(
                        (address.as_str(), p.height, p.position),
                        (p.received, p.sent, p.timestamp, &p.txid),
                    )?;
                }
                newest = Some((block.height, block.hash));
            }
            if let Some((height, hash)) = &newest {
                txn.open_table(STATE)?.insert(0, (*height, hash))?;
            }
        }
        txn.commit()?;
        self.disk = newest;
        self.tail.drain(..count);
        Ok(())
    }

    fn clear(&mut self) -> Res<()> {
        let txn = self.db.begin_write()?;
        txn.delete_table(TXS)?;
        txn.delete_table(OUTPUTS)?;
        txn.delete_table(PAYMENTS)?;
        txn.delete_table(STATE)?;
        txn.open_table(TXS)?;
        txn.open_table(OUTPUTS)?;
        txn.open_table(PAYMENTS)?;
        txn.open_table(STATE)?;
        txn.commit()?;
        self.disk = None;
        self.tail.clear();
        Ok(())
    }

    /// Value of any output ever created on the indexed chain, spent or not.
    pub fn output_value(&self, key: &[u8; 36]) -> Res<Option<u64>> {
        for block in self.tail.iter().rev() {
            if let Some(o) = block.outputs.iter().find(|o| &o.0 == key) {
                return Ok(Some(o.1));
            }
        }
        let table = self.db.begin_read()?.open_table(OUTPUTS)?;
        let value = table.get(key)?.map(|g| g.value());
        Ok(value)
    }

    /// Block height and position of a transaction.
    pub fn find_tx(&self, txid: &Hash) -> Res<Option<(u64, u32)>> {
        for block in self.tail.iter().rev() {
            if let Some(pos) = block.txs.iter().position(|t| t == txid) {
                return Ok(Some((block.height, u32::try_from(pos)?)));
            }
        }
        let table = self.db.begin_read()?.open_table(TXS)?;
        let place = table.get(txid)?.map(|g| g.value());
        Ok(place)
    }

    /// All payments of `address`, newest first.
    pub fn payments(&self, address: &str) -> Res<Vec<Payment>> {
        let mut list: Vec<Payment> = self
            .tail
            .iter()
            .rev()
            .flat_map(|b| b.payments.iter().rev())
            .filter(|(a, _)| a == address)
            .map(|(_, p)| p.clone())
            .collect();
        let table = self.db.begin_read()?.open_table(PAYMENTS)?;
        for row in table.range((address, 0, 0)..=(address, u64::MAX, u32::MAX))?.rev() {
            let (key, value) = row?;
            let (_, height, position) = key.value();
            let (received, sent, timestamp, txid) = value.value();
            list.push(Payment { height, position, timestamp, txid: *txid, received, sent });
        }
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qtmc_node::node::{devnet_founder_addresses, ChainNode, NetworkMode};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("qtmc-index-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mine(node: &ChainNode, to: &str, count: usize) {
        for _ in 0..count {
            node.mine_next_block_with(to, &AtomicBool::new(false), 1, &AtomicU64::new(0)).unwrap().unwrap();
        }
    }

    /// Two nodes with the same first block, each on its own branch.
    fn two_branches(name: &str, common: usize, ours: usize, theirs: usize) -> (PathBuf, ChainNode, ChainNode) {
        let dir = folder(name);
        let who = devnet_founder_addresses();
        let first = ChainNode::open(dir.join("a"), NetworkMode::Devnet).unwrap();
        first.bootstrap_genesis(None).unwrap();
        mine(&first, &who[2], common);
        drop(first);
        std::fs::create_dir_all(dir.join("b")).unwrap();
        std::fs::copy(dir.join("a/chain.redb"), dir.join("b/chain.redb")).unwrap();
        let a = ChainNode::open(dir.join("a"), NetworkMode::Devnet).unwrap();
        let b = ChainNode::open(dir.join("b"), NetworkMode::Devnet).unwrap();
        mine(&a, &who[0], ours);
        mine(&b, &who[1], theirs);
        (dir, a, b)
    }

    fn switch_to(a: &ChainNode, b: &ChainNode, from: u64) {
        let tip = b.storage().tip_height().unwrap().unwrap();
        for height in from..=tip {
            let block = b.storage().get_block_by_height(height).unwrap().unwrap();
            a.storage().accept_block(&block).unwrap();
        }
        assert_eq!(a.storage().tip().unwrap(), b.storage().tip().unwrap());
    }

    fn view(index: &PaymentIndex) -> Vec<Vec<Payment>> {
        devnet_founder_addresses().iter().map(|a| index.payments(a).unwrap()).collect()
    }

    fn small(path: &Path) -> PaymentIndex {
        let mut index = PaymentIndex::open(path).unwrap();
        (index.keep, index.batch) = (4, 3);
        index
    }

    fn follow(index: &mut PaymentIndex, node: &ChainNode) {
        for _ in 0..100 {
            if index.update(node.storage(), 5).unwrap() {
                return;
            }
        }
        panic!("the index never reached the tip");
    }

    #[test]
    fn a_replaced_branch_leaves_no_trace() {
        // Fork inside the blocks kept in memory.
        let (dir, a, b) = two_branches("shallow", 12, 2, 4);
        let mut index = small(&dir.join("i.redb"));
        follow(&mut index, &a);
        assert!(index.disk.is_some(), "part of the chain must be on disk");
        let who = devnet_founder_addresses();
        let gone = index.payments(&who[0]).unwrap()[0].txid;
        assert!(index.find_tx(&gone).unwrap().is_some());
        switch_to(&a, &b, 13);
        follow(&mut index, &a);
        let mut fresh = small(&dir.join("fresh.redb"));
        follow(&mut fresh, &b);
        assert_eq!(view(&index), view(&fresh));
        assert_eq!(index.find_tx(&gone).unwrap(), None);
        assert_eq!(index.payments(&who[1]).unwrap().len(), 1 + 4);
        drop((a, b, index, fresh));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_fork_below_the_saved_blocks_rebuilds_the_index() {
        let (dir, a, b) = two_branches("deep", 2, 14, 16);
        let mut index = small(&dir.join("i.redb"));
        follow(&mut index, &a);
        assert!(index.disk.unwrap().0 > 2);
        switch_to(&a, &b, 3);
        follow(&mut index, &a);
        let mut fresh = small(&dir.join("fresh.redb"));
        follow(&mut fresh, &b);
        assert_eq!(view(&index), view(&fresh));
        drop((a, b, index, fresh));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_index_continues_after_a_restart_and_survives_damage() {
        let (dir, a, b) = two_branches("restart", 15, 0, 0);
        let path = dir.join("i.redb");
        let mut index = small(&path);
        follow(&mut index, &a);
        let expected = view(&index);
        let saved = index.disk;
        drop(index);
        let mut index = small(&path);
        assert_eq!(index.newest(), saved);
        follow(&mut index, &a);
        assert_eq!(view(&index), expected);
        drop(index);
        std::fs::write(&path, b"not a database").unwrap();
        let mut index = small(&path);
        follow(&mut index, &a);
        assert_eq!(view(&index), expected);
        drop((a, b, index));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
