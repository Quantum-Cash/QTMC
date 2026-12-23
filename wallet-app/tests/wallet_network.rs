//! The app's engine against a separate mining node, over a real local connection.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use qtmc_node::node::{devnet_founder_keypairs, ChainNode, NetworkMode};
use qtmc_node::p2p::{P2pServer, PeerTarget};
use qtmc_node::wallet::WalletKeystore;
use qtmc_wallet_app::engine::{Engine, Found, Options, Sync};
use qtmc_wallet_app::payment::max_coins_per_tx;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("qtmc-wallet-app-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Devnet stamps Block 0 with the current time, so all nodes of a test start from one copy.
fn genesis(dir: &TempDir) {
    static BLOCK_0: OnceLock<Vec<u8>> = OnceLock::new();
    let file = BLOCK_0.get_or_init(|| {
        let first = TempDir::new("genesis");
        ChainNode::open(&first.0, NetworkMode::Devnet).unwrap().bootstrap_genesis(None).unwrap();
        std::fs::read(first.0.join("chain.redb")).unwrap()
    });
    let target = dir.0.join("chain.redb");
    if !target.exists() {
        std::fs::write(target, file).unwrap();
    }
}

struct Miner {
    node: Arc<ChainNode>,
    p2p: Arc<P2pServer>,
    address: String,
}

impl Miner {
    fn start(dir: &TempDir, address: &str) -> Self {
        genesis(dir);
        let node = Arc::new(ChainNode::open(&dir.0, NetworkMode::Devnet).unwrap());
        let p2p = Arc::new(P2pServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&node), vec![]).unwrap());
        let accept = Arc::clone(&p2p);
        thread::spawn(move || accept.accept_loop());
        Self { node, p2p, address: address.to_string() }
    }

    fn mine(&self, blocks: usize) {
        for _ in 0..blocks {
            let block = self
                .node
                .mine_next_block_with(&self.address, &AtomicBool::new(false), 2, &AtomicU64::new(0))
                .unwrap()
                .expect("a block");
            let _ = self.p2p.announce_mined_block(&block);
        }
    }

    fn height(&self) -> u64 {
        self.node.storage().tip_height().unwrap().unwrap()
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "timed out waiting for: {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

fn open_app(dir: &TempDir, miner: &Miner) -> Arc<Engine> {
    genesis(dir);
    let options = Options {
        data_dir: dir.0.clone(),
        network: NetworkMode::Devnet,
        peers: vec![PeerTarget::Addr(miner.p2p.local_addr().unwrap())],
    };
    Engine::start(options, || {}).unwrap()
}

fn wait_ready(app: &Engine, miner: &Miner) {
    wait_for("sync", || {
        let s = app.snapshot();
        s.sync == Sync::Ready && s.height == miner.height() && s.wallet.is_some()
    });
}

const COIN: u64 = 100_000_000;

#[test]
fn sync_send_confirm_and_search() {
    let (miner_dir, app_dir) = (TempDir::new("miner"), TempDir::new("app"));
    let keys = devnet_founder_keypairs();
    let alice = WalletKeystore::from_keypair(&keys[0].1, &keys[0].2, "correct horse").unwrap();
    let bob = WalletKeystore::from_keypair(&keys[1].1, &keys[1].2, "x").unwrap().address;
    let miner = Miner::start(&miner_dir, &bob);
    miner.mine(3);

    let app = open_app(&app_dir, &miner);
    app.set_address(Some(alice.address.clone()));
    wait_ready(&app, &miner);
    let start = app.snapshot().wallet.unwrap();
    assert_eq!(start.available, 42_000 * COIN);
    assert_eq!(start.locked, 168_000 * COIN);
    assert_eq!(start.payments.len(), 1, "the premine is one transaction");

    // Refusals leave everything as it was.
    assert!(app.plan("qtmc1nope", COIN).is_err());
    assert!(app.plan(&bob, 43_000 * COIN).is_err());
    let plan = app.plan(&bob, 25 * COIN).unwrap();
    assert!(app.send(&alice, "wrong", &plan).unwrap_err().contains("Wrong passphrase"));
    assert_eq!(miner.node.mempool_tx_count(), 0);

    let ids = app.send(&alice, "correct horse", &plan).unwrap();
    assert_eq!(ids.len(), 1);
    // The same plan again would reuse the same coins.
    assert!(app.send(&alice, "correct horse", &plan).unwrap_err().contains("changed"));
    wait_for("the payment to reach the miner", || miner.node.mempool_tx_count() == 1);
    wait_for("the pending view", || app.snapshot().wallet.is_some_and(|w| w.pending.len() == 1));
    let waiting = app.snapshot().wallet.unwrap();
    assert_eq!(waiting.available + waiting.returning, 42_000 * COIN - 25 * COIN - plan.fee());

    miner.mine(1);
    wait_for("confirmation", || {
        app.snapshot().wallet.is_some_and(|w| w.pending.is_empty() && w.payments.len() == 2)
    });
    let after = app.snapshot().wallet.unwrap();
    assert_eq!(after.available, 42_000 * COIN - 25 * COIN - plan.fee());
    assert_eq!(after.returning, 0);
    let newest = &after.payments[0];
    assert_eq!(newest.sent - newest.received, 25 * COIN + plan.fee());
    assert_eq!(hex::encode(newest.txid), ids[0]);

    let Found::Tx(tx) = app.search(&ids[0]).unwrap() else { panic!("transaction not found") };
    assert_eq!(tx.fee(), plan.fee());
    assert_eq!(tx.height, miner.height());
    assert!(tx.outputs.iter().any(|o| o.0 == bob && o.1 == 25 * COIN));
    let Found::Address { payments, .. } = app.search(&bob).unwrap() else { panic!() };
    assert_eq!(payments.len(), 1 + 4 + 1, "premine, 4 mined blocks, 1 payment");
    assert_eq!(payments.iter().filter(|p| p.is_new_coins()).count(), 5);
    let Found::Block(block) = app.search(&tx.height.to_string()).unwrap() else { panic!() };
    assert_eq!(block.hash, tx.block_hash);
    assert!(matches!(app.search(&tx.block_hash).unwrap(), Found::Block(_)));
    assert!(matches!(app.search(&"00".repeat(32)).unwrap(), Found::Nothing));
    assert!(app.search("hello").is_err());
    app.stop();
}

#[test]
fn waiting_payment_survives_restart_and_is_sent_again() {
    let (miner_dir, app_dir) = (TempDir::new("miner2"), TempDir::new("app2"));
    let keys = devnet_founder_keypairs();
    let alice = WalletKeystore::from_keypair(&keys[0].1, &keys[0].2, "p").unwrap();
    let bob = keys[1].0.clone();
    let miner = Miner::start(&miner_dir, &bob);
    miner.mine(1);
    let sent;
    {
        let app = open_app(&app_dir, &miner);
        app.set_address(Some(alice.address.clone()));
        wait_ready(&app, &miner);
        sent = app.send(&alice, "p", &app.plan(&bob, COIN).unwrap()).unwrap();
        app.stop();
    }
    // A second app folder stands in for the restart: same sent.json, empty memory.
    let new_dir = TempDir::new("app2-restarted");
    std::fs::copy(app_dir.0.join("sent.json"), new_dir.0.join("sent.json")).unwrap();
    let miner2_dir = TempDir::new("miner2b");
    let miner2 = Miner::start(&miner2_dir, &bob);
    miner2.mine(1);
    assert_eq!(miner2.node.mempool_tx_count(), 0);
    let app = open_app(&new_dir, &miner2);
    app.set_address(Some(alice.address.clone()));
    wait_ready(&app, &miner2);
    wait_for("the payment to be sent again", || miner2.node.mempool_tx_count() == 1);
    miner2.mine(1);
    wait_for("confirmation", || {
        app.snapshot().wallet.is_some_and(|w| w.pending.is_empty() && hex::encode(w.payments[0].txid) == sent[0])
    });
    app.stop();
}

/// Mines past coinbase maturity, so it also covers writing the index to disk.
#[test]
fn a_miner_can_send_more_than_one_transaction_holds() {
    let (miner_dir, app_dir) = (TempDir::new("miner3"), TempDir::new("app3"));
    let owner = WalletKeystore::generate("p").unwrap();
    let to = devnet_founder_keypairs()[1].0.clone();
    let miner = Miner::start(&miner_dir, &owner.address);
    miner.mine(100 + 30);
    let app = open_app(&app_dir, &miner);
    app.set_address(Some(owner.address.clone()));
    wait_ready(&app, &miner);
    let before = app.snapshot().wallet.unwrap();
    assert_eq!(before.payments.len(), 130);
    assert_eq!(before.coins.len(), 30, "rewards of blocks 1 to 30 are at least 100 blocks old");
    let plan = app.plan(&to, before.max_sendable).unwrap();
    assert_eq!(plan.parts.len(), 2);
    assert_eq!(plan.parts[0].coins.len(), max_coins_per_tx());
    assert_eq!(app.send(&owner, "p", &plan).unwrap().len(), 2);
    wait_for("both transactions", || miner.node.mempool_tx_count() == 2);
    miner.mine(1);
    let Found::Address { payments, .. } = ({
        wait_for("indexing", || matches!(app.search(&to), Ok(Found::Address { payments, .. }) if payments.len() == 3));
        app.search(&to).unwrap()
    }) else { panic!() };
    let received: u64 = payments.iter().filter(|p| !p.is_new_coins()).map(|p| p.received).sum();
    assert_eq!(received, before.max_sendable);
    app.stop();
}
