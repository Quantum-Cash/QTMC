//! The private node inside the app, and everything the window asks of it.
//!
//! The node dials out only. It accepts no connections, offers no RPC and does not mine.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use qtmc_node::node::{BlockView, ChainNode, NetworkMode, NodeError, UtxoView};
use qtmc_node::p2p::{P2pServer, PeerTarget};
use qtmc_node::storage::{unix_now, ChainTip};
use qtmc_node::wallet::{build_and_sign_transfer, WalletKeystore};
use qtmc_node::{is_valid_address, OutPoint};

use crate::index::{Payment, PaymentIndex};
use crate::payment::{self, Plan};
use crate::pending::{Pending, PendingStore, SAFE_CONFIRMATIONS};

const TICK: Duration = Duration::from_millis(700);
const RESEND_EVERY: Duration = Duration::from_secs(45);
/// Blocks indexed before the window can ask a question again.
const INDEX_STEP: usize = 200;
/// While downloading, rebuild the balance and history only this often.
const REBUILD_EVERY: Duration = Duration::from_secs(3);
/// A tip older than this means the chain is still being downloaded (blocks come every 30 s).
const TIP_FRESH_SECS: u64 = 1_800;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sync {
    #[default]
    Connecting,
    /// Downloading or indexing. `have` of about `goal` blocks.
    Syncing { have: u64, goal: u64 },
    Ready,
}

/// What the wallet view was built from; it is rebuilt when this changes.
#[derive(Debug, Clone, PartialEq)]
struct ViewKey {
    address: Option<String>,
    tip: Option<ChainTip>,
    indexed: Option<(u64, [u8; 32])>,
    pending: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub sync: Sync,
    pub height: u64,
    pub tip_time: u64,
    pub peers: usize,
    pub wallet: Option<WalletState>,
    /// A problem in the background work the user should see.
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct WalletState {
    pub address: String,
    /// Can be sent right now.
    pub available: u64,
    /// New mining rewards and vested coins that cannot be spent yet.
    pub locked: u64,
    /// Change of payments that are not in a block yet.
    pub returning: u64,
    pub max_sendable: u64,
    pub coins: Arc<Vec<UtxoView>>,
    /// Newest first.
    pub payments: Arc<Vec<Payment>>,
    /// Payments sent from here that are waiting or were refused.
    pub pending: Vec<Pending>,
}

#[derive(Debug, Clone)]
pub enum Found {
    Address { address: String, spendable: u64, locked: u64, payments: Arc<Vec<Payment>> },
    Tx(Box<TxDetails>),
    Block(Box<BlockView>),
    Nothing,
}

#[derive(Debug, Clone)]
pub struct TxDetails {
    pub txid: String,
    pub height: u64,
    pub block_hash: String,
    pub timestamp: u64,
    pub new_coins: bool,
    /// (address, value)
    pub inputs: Vec<(String, u64)>,
    /// (address, value, unlock height)
    pub outputs: Vec<(String, u64, u64)>,
}

impl TxDetails {
    pub fn fee(&self) -> u64 {
        if self.new_coins {
            return 0;
        }
        let paid: u64 = self.inputs.iter().map(|i| i.1).sum();
        paid.saturating_sub(self.outputs.iter().map(|o| o.1).sum())
    }
}

/// Redial after this much silence. A new block is announced about every 30 seconds, so a longer
/// gap usually means the computer slept or changed networks and the connection is dead.
const IDLE_LIMIT: Duration = Duration::from_secs(300);

pub struct Options {
    pub data_dir: PathBuf,
    pub network: NetworkMode,
    pub peers: Vec<PeerTarget>,
}

pub struct Engine {
    node: Arc<ChainNode>,
    p2p: Arc<P2pServer>,
    index: Mutex<PaymentIndex>,
    pending: Mutex<PendingStore>,
    snapshot: Mutex<Snapshot>,
    address: Mutex<Option<String>>,
    /// One payment at a time, so two can never pick the same coins.
    sending: Mutex<()>,
    /// Raised whenever the pending list changes, so the wallet view is rebuilt.
    pending_version: AtomicU64,
    stop: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Engine {
    /// Open the chain and connect. `changed` is called whenever the window should redraw.
    pub fn start(options: Options, changed: impl Fn() + Send + 'static) -> Result<Arc<Self>, String> {
        let dir = &options.data_dir;
        std::fs::create_dir_all(dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
        let (relay_tx, relay_rx) = mpsc::channel();
        let node = ChainNode::open(dir, options.network).map_err(|e| open_error(dir, &e))?;
        let node = Arc::new(node.with_relay_tx(relay_tx));
        node.verify_stored_genesis().map_err(|e| e.to_string())?;
        if node.storage().tip().map_err(|e| e.to_string())?.is_none() {
            node.bootstrap_genesis(None).map_err(|e| e.to_string())?;
        }
        let index = PaymentIndex::open(&dir.join("payments.redb"))
            .map_err(|e| format!("Cannot open the payment index: {e}"))?;
        let pending = PendingStore::load(&dir.join("sent.json"))?;

        // The node library always binds a port. This one is local, random and never accepts.
        let local = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let p2p = P2pServer::start(local, Arc::clone(&node), options.peers)
            .map_err(|e| e.to_string())?
            // Seeds count wallet apps apart from nodes and miners by this name.
            .with_user_agent(concat!("qtmc-wallet/", env!("CARGO_PKG_VERSION")))
            .with_idle_limit(IDLE_LIMIT);
        let p2p = Arc::new(p2p);
        let _ = Arc::clone(&p2p).reconnect_loop(5);
        {
            let p2p = Arc::clone(&p2p);
            thread::spawn(move || {
                for tx in relay_rx {
                    let _ = p2p.gossip_tx(&tx);
                }
            });
        }

        let engine = Arc::new(Self {
            node,
            p2p,
            index: Mutex::new(index),
            pending: Mutex::new(pending),
            snapshot: Mutex::new(Snapshot::default()),
            address: Mutex::new(None),
            sending: Mutex::new(()),
            pending_version: AtomicU64::new(0),
            stop: AtomicBool::new(false),
        });
        let worker = Arc::clone(&engine);
        thread::spawn(move || worker.run(&changed));
        Ok(engine)
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.p2p.stop();
    }

    pub fn snapshot(&self) -> Snapshot {
        lock(&self.snapshot).clone()
    }

    /// Show this address. The key is not needed for that.
    pub fn set_address(&self, address: Option<String>) {
        *lock(&self.address) = address;
        lock(&self.snapshot).wallet = None;
        self.pending_version.fetch_add(1, Ordering::Relaxed);
    }

    fn run(&self, changed: &dyn Fn()) {
        let mut last_resend: Option<Instant> = None;
        let mut view: Option<(ViewKey, Instant)> = None;
        while !self.stop.load(Ordering::Relaxed) {
            let indexed = lock(&self.index).update(self.node.storage(), INDEX_STEP);
            let (at_tip, mut problem) = match indexed {
                Ok(done) => (done, None),
                Err(e) => (false, Some(format!("Reading the chain failed: {e}"))),
            };
            if at_tip {
                // Right after (re)connecting, and then every RESEND_EVERY.
                let ready = matches!(lock(&self.snapshot).sync, Sync::Ready);
                if !ready {
                    last_resend = None;
                }
                let due = ready && last_resend.is_none_or(|t| t.elapsed() >= RESEND_EVERY);
                if let Err(e) = self.follow_pending(due) {
                    problem = Some(e);
                }
                if due {
                    last_resend = Some(Instant::now());
                }
            }
            if let Err(e) = self.refresh(problem.clone(), at_tip, &mut view) {
                lock(&self.snapshot).problem = Some(e);
            }
            changed();
            if at_tip || problem.is_some() {
                thread::sleep(TICK);
            }
        }
    }

    fn sync_state(&self, tip: u64, tip_time: u64, at_tip: bool) -> (Sync, usize) {
        let (peers, best) = self.p2p.peer_summary();
        let indexed = lock(&self.index).height().unwrap_or(0);
        let age = unix_now().saturating_sub(tip_time);
        // Peers report their height only when connecting, so also estimate from the clock.
        let mut goal = best.unwrap_or(0).max(tip);
        if age > TIP_FRESH_SECS && self.node.network() == NetworkMode::Mainnet {
            goal = goal.max(tip + 1);
        }
        let state = if peers == 0 {
            Sync::Connecting
        } else if goal > tip || !at_tip {
            Sync::Syncing { have: tip.min(indexed), goal }
        } else {
            Sync::Ready
        };
        (state, peers)
    }

    fn refresh(
        &self,
        problem: Option<String>,
        at_tip: bool,
        view: &mut Option<(ViewKey, Instant)>,
    ) -> Result<(), String> {
        let storage = self.node.storage();
        let tip = storage.tip().map_err(|e| e.to_string())?;
        let height = tip.as_ref().map_or(0, |t| t.height);
        let address = lock(&self.address).clone();
        let key = ViewKey {
            address: address.clone(),
            tip,
            indexed: lock(&self.index).newest(),
            pending: self.pending_version.load(Ordering::Relaxed),
        };
        let tip_time = match view {
            Some((old, _)) if old.tip == key.tip => lock(&self.snapshot).tip_time,
            _ => storage
                .get_block_by_height(height)
                .map_err(|e| e.to_string())?
                .map_or(0, |b| b.header.timestamp),
        };
        let (sync, peers) = self.sync_state(height, tip_time, at_tip);

        let rebuild = match view {
            Some((old, _)) if *old == key => false,
            Some((old, when)) if old.address == key.address && old.pending == key.pending => {
                at_tip || when.elapsed() >= REBUILD_EVERY
            }
            _ => true,
        };
        let wallet = match &address {
            Some(address) if rebuild => Some(self.wallet_state(address)?),
            _ => None,
        };
        // The user may have switched wallets meanwhile: never show one wallet as another.
        let current = lock(&self.address);
        let mut snap = lock(&self.snapshot);
        if rebuild && *current == address {
            snap.wallet = wallet;
            *view = Some((key, Instant::now()));
        }
        snap.sync = sync;
        snap.height = height;
        snap.tip_time = tip_time;
        snap.peers = peers;
        snap.problem = problem;
        Ok(())
    }

    fn wallet_state(&self, address: &str) -> Result<WalletState, String> {
        let payments = lock(&self.index).payments(address).map_err(|e| e.to_string())?;
        let pending = lock(&self.pending);
        let mine: Vec<Pending> = pending
            .list
            .iter()
            .filter(|p| p.from == address && p.confirmed_at.is_none())
            .cloned()
            .collect();
        let used = pending.used_coins();
        drop(pending);
        let all = self.node.get_utxos(address).map_err(|e| e.to_string())?;
        let locked = all.iter().filter(|c| !c.spendable).map(|c| c.value).sum();
        let coins: Vec<UtxoView> = all
            .into_iter()
            .filter(|c| c.spendable && !used.contains(&(c.txid.clone(), c.vout)))
            .collect();
        Ok(WalletState {
            address: address.to_string(),
            available: coins.iter().map(|c| c.value).sum(),
            locked,
            returning: mine.iter().filter(|p| p.is_waiting()).map(Pending::change).sum(),
            max_sendable: payment::max_sendable(&coins),
            coins: Arc::new(coins),
            payments: Arc::new(payments),
            pending: mine,
        })
    }

    /// Check sent payments against the chain, and offer the waiting ones to the network again.
    fn follow_pending(&self, resend: bool) -> Result<(), String> {
        let tip = self.node.storage().tip_height().map_err(|e| e.to_string())?.unwrap_or(0);
        // Take the pending lock only briefly at a time: the window reads it too.
        let known: Vec<([u8; 32], Option<u64>)> = {
            let ids: Vec<_> = lock(&self.pending).list.iter().map(Pending::txid).collect();
            let index = lock(&self.index);
            let mut found = Vec::with_capacity(ids.len());
            for id in ids {
                let place = index.find_tx(&id).map_err(|e| e.to_string())?;
                found.push((id, place.map(|(height, _)| height)));
            }
            found
        };
        let mut store = lock(&self.pending);
        let before = store.list.len();
        let mut changed = false;
        for p in &mut store.list {
            if let Some((_, height)) = known.iter().find(|(id, _)| *id == p.txid()) {
                if p.confirmed_at != *height {
                    self.pending_version.fetch_add(1, Ordering::Relaxed);
                }
                p.confirmed_at = *height;
                if height.is_some() && p.failed.take().is_some() {
                    changed = true;
                }
            }
        }
        store.list.retain(|p| p.confirmed_at.is_none_or(|h| tip.saturating_sub(h) < SAFE_CONFIRMATIONS));
        changed |= store.list.len() != before;

        if resend {
            for p in store.list.iter_mut().filter(|p| p.is_waiting()) {
                match self.node.submit_tx(p.tx.clone()) {
                    Ok(_) => {}
                    Err(NodeError::DuplicateTransaction) => {
                        let _ = self.p2p.gossip_tx(&p.tx);
                    }
                    Err(NodeError::MissingUtxo(_)) => {
                        // The coins are gone but the payment isn't in the index: it was either
                        // confirmed a moment ago, or the coins were spent by another payment.
                        if self.coins_spent_elsewhere(p)? {
                            p.failed = Some("Its coins were already used by another payment.".into());
                            changed = true;
                        }
                    }
                    // For example a full waiting list. Try again later.
                    Err(_) => {}
                }
            }
        }
        if changed {
            self.pending_version.fetch_add(1, Ordering::Relaxed);
            store.save().map_err(|e| format!("Cannot save the list of sent payments: {e}"))?;
        }
        Ok(())
    }

    /// `true` only if the index is at the node's tip and does not contain the payment, while a
    /// coin it needs is on the chain and spent.
    fn coins_spent_elsewhere(&self, p: &Pending) -> Result<bool, String> {
        let index = lock(&self.index);
        let tip = self.node.storage().tip().map_err(|e| e.to_string())?;
        if index.newest() != tip.map(|t| (t.height, t.hash)) {
            return Ok(false);
        }
        if index.find_tx(&p.txid()).map_err(|e| e.to_string())?.is_some() {
            return Ok(false);
        }
        for input in &p.tx.inputs {
            let created = index.output_value(&input.prev_out.to_bytes()).map_err(|e| e.to_string())?;
            let unspent = self.node.storage().get_utxo(&input.prev_out).map_err(|e| e.to_string())?;
            if created.is_some() && unspent.is_none() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Remove a refused payment from the list.
    pub fn forget_failed(&self, txid: &[u8; 32]) -> Result<(), String> {
        let mut store = lock(&self.pending);
        store.list.retain(|p| p.failed.is_none() || p.txid() != *txid);
        self.pending_version.fetch_add(1, Ordering::Relaxed);
        store.save().map_err(|e| e.to_string())
    }

    /// Work out how an amount would be sent, without signing anything.
    pub fn plan(&self, to: &str, amount: u64) -> Result<Plan, String> {
        let to = to.trim();
        if !is_valid_address(to) {
            return Err("That is not a valid QTMC address. It starts with qtmc1 and has 45 characters.".into());
        }
        let snap = self.snapshot();
        if snap.sync != Sync::Ready {
            return Err("Wait until the wallet is up to date with the network.".into());
        }
        let wallet = snap.wallet.ok_or("Open a wallet first.")?;
        payment::plan(&wallet.coins, to, amount)
    }

    /// Sign and send a plan the user has confirmed. Returns the transaction IDs.
    pub fn send(&self, keystore: &WalletKeystore, passphrase: &str, plan: &Plan) -> Result<Vec<String>, String> {
        let _one_at_a_time = lock(&self.sending);
        if self.snapshot().sync != Sync::Ready {
            return Err("The wallet is not connected or not up to date. Nothing was sent.".into());
        }
        // The balance may have changed since the user saw the plan.
        let used = lock(&self.pending).used_coins();
        let unspent = self.node.get_utxos(&keystore.address).map_err(|e| e.to_string())?;
        let all_free = plan.parts.iter().flat_map(|p| &p.coins).all(|c| {
            !used.contains(&(c.txid.clone(), c.vout))
                && unspent.iter().any(|u| u.spendable && u.txid == c.txid && u.vout == c.vout && u.value == c.value)
        });
        if !all_free {
            return Err("Your balance changed in the meantime. Nothing was sent. Please review the payment again.".into());
        }
        let chain_id = self
            .node
            .storage()
            .chain_id()
            .map_err(|e| e.to_string())?
            .ok_or("The chain is not ready.")?;

        let key = keystore.decrypt(passphrase).map_err(|e| match e {
            qtmc_node::wallet::WalletError::DecryptionFailed
            | qtmc_node::wallet::WalletError::EmptyPassphrase => "Wrong passphrase. Nothing was sent.".to_string(),
            other => format!("{other}. Nothing was sent."),
        })?;
        let mut signed = Vec::with_capacity(plan.parts.len());
        for part in &plan.parts {
            let tx = build_and_sign_transfer(&key, &part.coins, &plan.to, part.amount, part.fee, chain_id)
                .map_err(|e| format!("{e}. Nothing was sent."))?;
            signed.push(Pending {
                tx,
                from: keystore.address.clone(),
                to: plan.to.clone(),
                amount: part.amount,
                fee: part.fee,
                created: unix_now(),
                failed: None,
                confirmed_at: None,
            });
        }
        drop(key);

        // Save first: if the app stops halfway, it still knows what may be on its way.
        let mut store = lock(&self.pending);
        self.pending_version.fetch_add(1, Ordering::Relaxed);
        let old_len = store.list.len();
        store.list.extend(signed.iter().cloned());
        if let Err(e) = store.save() {
            store.list.truncate(old_len);
            return Err(format!("Cannot save the payment ({e}). Nothing was sent."));
        }
        let mut sent = Vec::new();
        for p in &signed {
            match self.node.submit_tx(p.tx.clone()) {
                Ok(done) => sent.push(done.txid),
                Err(e) => {
                    // Parts that were not handed over are certain not to be on their way.
                    store.list.truncate(old_len + sent.len());
                    let _ = store.save();
                    return Err(if sent.is_empty() {
                        format!("The payment was refused: {e}. Nothing was sent.")
                    } else {
                        format!(
                            "Only {} of {} transactions were sent; see Activity. The next one was refused: {e}",
                            sent.len(),
                            signed.len()
                        )
                    });
                }
            }
        }
        Ok(sent)
    }

    /// Look up an address, a transaction ID, a block number or a block hash.
    pub fn search(&self, query: &str) -> Result<Found, String> {
        let query = query.trim();
        if is_valid_address(query) {
            let balance = self.node.get_balance(query).map_err(|e| e.to_string())?;
            let payments = lock(&self.index).payments(query).map_err(|e| e.to_string())?;
            return Ok(Found::Address {
                address: query.to_string(),
                spendable: balance.spendable,
                locked: balance.locked,
                payments: Arc::new(payments),
            });
        }
        let number = query.replace([',', '#'], "");
        if number.len() < 20 && number.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(height) = number.parse() {
                let block = self.node.get_block_by_height(height).map_err(|e| e.to_string())?;
                return Ok(block.map_or(Found::Nothing, |b| Found::Block(Box::new(b))));
            }
        }
        let Some(id) = hex::decode(query).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
            return Err("Enter a transaction ID, an address, a block number or a block hash.".into());
        };
        if let Some(details) = self.tx_details(&id)? {
            return Ok(Found::Tx(Box::new(details)));
        }
        let block = self.node.get_block_by_hash(&hex::encode(id)).map_err(|e| e.to_string())?;
        Ok(block.map_or(Found::Nothing, |b| Found::Block(Box::new(b))))
    }

    pub fn tx_details(&self, txid: &[u8; 32]) -> Result<Option<TxDetails>, String> {
        let index = lock(&self.index);
        let Some((height, position)) = index.find_tx(txid).map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        let block = self.node.storage().get_block_by_height(height).map_err(|e| e.to_string())?;
        let Some(block) = block else { return Ok(None) };
        let Some(tx) = block.transactions.get(position as usize) else { return Ok(None) };
        let real_id = if position == 0 { tx.coinbase_txid(height) } else { tx.txid() };
        if real_id != *txid {
            // The chain switched branches a moment ago; the index catches up within a second.
            return Ok(None);
        }
        let mut inputs = Vec::with_capacity(tx.inputs.len());
        for input in &tx.inputs {
            let coin: &OutPoint = &input.prev_out;
            let value = index.output_value(&coin.to_bytes()).map_err(|e| e.to_string())?.unwrap_or(0);
            inputs.push((qtmc_node::derive_address(&input.public_key), value));
        }
        Ok(Some(TxDetails {
            txid: hex::encode(txid),
            height,
            block_hash: hex::encode(block.hash()),
            timestamp: block.header.timestamp,
            new_coins: position == 0,
            inputs,
            outputs: tx.outputs.iter().map(|o| (o.address.clone(), o.value, o.unlock_height)).collect(),
        }))
    }
}

fn open_error(dir: &Path, err: &NodeError) -> String {
    let text = err.to_string();
    if text.contains("already open") || text.contains("Cannot acquire lock") {
        return "The QTMC wallet is already open. Close the other window first.".into();
    }
    format!("Cannot open the chain data in {}: {text}", dir.display())
}
