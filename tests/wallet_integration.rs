#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use qtmc_node::node::{devnet_founder_keypairs, ChainNode, NetworkMode, UtxoView};
use qtmc_node::rpc::RpcServer;
use qtmc_node::wallet::{
    select_spendable_utxos, send_from_keystore, RpcClient, WalletError, WalletKeystore,
    VAULT_CIPHER, VAULT_KDF,
};
use qtmc_node::{
    block_subsidy, chain_id_from_genesis_hash, derive_address, OutPoint, Transaction, TxInput,
    TxOutput, BLOCKS_PER_MONTH, COIN_UNIT,
};

static WALLET_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = WALLET_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qtmc_wallet_{}_{}_{}",
            prefix,
            std::process::id(),
            seq
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn keystore_encrypt_decrypt_roundtrip_and_wrong_passphrase() {
    let tmp = TempDir::new("keystore_roundtrip");
    let ks_path = tmp.path.join("wallet.json");
    let pass = "quantum-safe-passphrase-123";

    let ks = WalletKeystore::generate(pass).expect("keygen succeeds");
    assert_eq!(ks.vault.kdf, VAULT_KDF);
    assert_eq!(ks.vault.cipher, VAULT_CIPHER);
    assert!(!ks.vault.salt_b64.is_empty());
    assert!(!ks.vault.nonce_b64.is_empty());
    assert!(!ks.vault.ciphertext_b64.is_empty());

    ks.save_to_file(&ks_path, false).expect("save keystore");

    // Refuses overwrite without explicit force=true
    assert!(matches!(
        ks.save_to_file(&ks_path, false),
        Err(WalletError::KeystoreAlreadyExists(_))
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ks_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Loading public metadata works without passphrase
    let loaded = WalletKeystore::load_from_file(&ks_path).expect("load keystore");
    assert_eq!(loaded.address, ks.address);

    // Wrong passphrase fails AEAD decryption
    assert!(matches!(
        loaded.decrypt("wrong-passphrase"),
        Err(WalletError::DecryptionFailed)
    ));

    // Correct passphrase decrypts and signs valid ML-DSA-65 signatures
    let unlocked = loaded.decrypt(pass).expect("decrypt succeeds");
    assert_eq!(unlocked.address(), ks.address);
    assert!(format!("{unlocked:?}").contains("<REDACTED>"));

    let digest = [0x42u8; 32];
    let sig = unlocked.sign_digest(&digest).expect("sign digest");
    let pk_arr: [u8; ml_dsa_65::PK_LEN] = unlocked.public_key_bytes().try_into().unwrap();
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr).unwrap();
    assert!(pk.verify(&digest, &sig, &[]));
}

#[test]
fn skips_locked_vesting_utxos_during_coin_selection() {
    let addr = derive_address(b"coin-select-test");
    let utxos = vec![
        UtxoView {
            txid: hex::encode([1u8; 32]),
            vout: 0,
            value: 1_000 * COIN_UNIT,
            address: addr.clone(),
            unlock_height: 0,
            spendable: true,
        },
        UtxoView {
            txid: hex::encode([2u8; 32]),
            vout: 1,
            value: 14_000 * COIN_UNIT,
            address: addr,
            unlock_height: BLOCKS_PER_MONTH,
            spendable: false,
        },
    ];

    // Need 1,500 coins at tip_height 100 -> locked 14,000-coin tranche MUST be skipped
    let err = select_spendable_utxos(&utxos, 100, 1_500 * COIN_UNIT).unwrap_err();
    assert!(matches!(
        err,
        WalletError::InsufficientSpendableBalance { available, needed }
        if available == 1_000 * COIN_UNIT && needed == 1_500 * COIN_UNIT
    ));

    // Need 900 coins -> selects only the unlocked UTXO
    let (selected, sum) = select_spendable_utxos(&utxos, 100, 900 * COIN_UNIT).unwrap();
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].unlock_height, 0);
    assert_eq!(sum, 1_000 * COIN_UNIT);
}

#[test]
fn wallet_send_over_rpc_skips_locked_utxos_and_confirms_after_seal() {
    let tmp = TempDir::new("e2e_send");
    let node = Arc::new(ChainNode::open(&tmp.path, NetworkMode::Devnet).expect("open devnet node"));
    node.bootstrap_genesis(None).expect("bootstrap genesis");

    // Derive chain_id from the genesis hash so transactions bind to this chain.
    let genesis_block = node
        .storage()
        .get_block_by_height(0)
        .expect("genesis readable")
        .expect("genesis exists");
    let chain_id = chain_id_from_genesis_hash(&genesis_block.hash());

    let server = RpcServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&node))
        .expect("start loopback RPC");
    let rpc_url = format!("http://{}", server.local_addr());
    let client = RpcClient::new(&rpc_url).expect("rpc client");

    // Create encrypted sender & recipient keystores
    let sender_pass = "sender-secret-pass";
    let sender_ks = WalletKeystore::generate(sender_pass).expect("sender keygen");
    let sender_ks_path = tmp.path.join("sender.json");
    sender_ks
        .save_to_file(&sender_ks_path, false)
        .expect("save sender keystore");

    let recipient_ks = WalletKeystore::generate("recipient-pass").expect("recipient keygen");
    let recipient_addr = recipient_ks.address.clone();

    let (miner_pk, _) = ml_dsa_65::try_keygen().expect("miner keygen");
    let miner_addr = derive_address(&miner_pk.into_bytes());

    // Fund sender from Devnet Founder #0 with 1 unlocked UTXO (500) + 1 locked UTXO (2,000 @ height 86,400)
    let founders = devnet_founder_keypairs();
    let (founder0_addr, founder0_pk, founder0_sk) = &founders[0];
    let founder0_utxos = client.get_utxos(founder0_addr).unwrap();
    let f0_unlocked = founder0_utxos.iter().find(|u| u.unlock_height == 0).unwrap();
    let f0_txid: [u8; 32] = hex::decode(&f0_unlocked.txid).unwrap().try_into().unwrap();

    let mut fund_tx = Transaction {
        version: 1,
        chain_id,
        inputs: vec![TxInput {
            prev_out: OutPoint {
                txid: f0_txid,
                vout: f0_unlocked.vout,
            },
            public_key: founder0_pk.clone().into_bytes().to_vec(),
            signature: vec![],
        }],
        outputs: vec![
            TxOutput {
                value: 500 * COIN_UNIT,
                address: sender_ks.address.clone(),
                unlock_height: 0,
            },
            TxOutput {
                value: 2_000 * COIN_UNIT,
                address: sender_ks.address.clone(),
                unlock_height: BLOCKS_PER_MONTH,
            },
            TxOutput {
                value: f0_unlocked.value - (2_500 * COIN_UNIT) - 10_000,
                address: founder0_addr.clone(),
                unlock_height: 0,
            },
        ],
    };
    let fund_sig = founder0_sk
        .try_sign(&fund_tx.signing_digest(), &[])
        .expect("sign funding tx");
    fund_tx.inputs[0].signature = fund_sig.to_vec();

    let submit_fund = client.submit_tx(&fund_tx).expect("submit funding tx");
    assert!(submit_fund.accepted);
    node.seal_pending_block(&miner_addr)
        .expect("seal funding block 1");

    // Verify sender balance splits spendable (500) vs locked (2,000)
    let bal_before = client.get_balance(&sender_ks.address).unwrap();
    assert_eq!(bal_before.spendable, 500 * COIN_UNIT);
    assert_eq!(bal_before.locked, 2_000 * COIN_UNIT);
    assert_eq!(bal_before.current_height, Some(1));

    // Trying to send 600 coins MUST fail locally before signing (locked 2,000-coin UTXO skipped)
    let over_err = send_from_keystore(
        &sender_ks_path,
        sender_pass,
        &recipient_addr,
        600 * COIN_UNIT,
        Some(COIN_UNIT),
        1,
        &rpc_url,
    )
    .unwrap_err();
    assert!(matches!(
        over_err,
        WalletError::InsufficientSpendableBalance { available, .. }
        if available == 500 * COIN_UNIT
    ));

    // Send 200 coins + 2 coin fee -> expects 298 coins change back to sender
    let summary = send_from_keystore(
        &sender_ks_path,
        sender_pass,
        &recipient_addr,
        200 * COIN_UNIT,
        Some(2 * COIN_UNIT),
        1,
        &rpc_url,
    )
    .expect("wallet send succeeds");
    assert_eq!(summary.amount, 200 * COIN_UNIT);
    assert_eq!(summary.fee, 2 * COIN_UNIT);
    assert_eq!(summary.change, 298 * COIN_UNIT);
    assert_eq!(summary.inputs_used, 1);
    assert_eq!(summary.mempool_size, 1);

    // Seal Block 2 and confirm final RPC balances
    let block2 = node
        .seal_pending_block(&miner_addr)
        .expect("seal transfer block 2");
    assert_eq!(block2.header.height, 2);

    let rec_bal = client.get_balance(&recipient_addr).unwrap();
    assert_eq!(rec_bal.spendable, 200 * COIN_UNIT);
    assert_eq!(rec_bal.locked, 0);

    let sender_after = client.get_balance(&sender_ks.address).unwrap();
    assert_eq!(sender_after.spendable, 298 * COIN_UNIT);
    assert_eq!(sender_after.locked, 2_000 * COIN_UNIT);
    assert_eq!(sender_after.total, 2_298 * COIN_UNIT);

    let miner_after = client.get_balance(&miner_addr).unwrap();
    assert_eq!(miner_after.spendable, 0);
    assert_eq!(miner_after.locked, block_subsidy(1) + block_subsidy(2) + 10_000 + 2 * COIN_UNIT);

    server.shutdown();
}

#[test]
fn coinbase_maturity_boundary_balance_submit_and_wallet_selection() {
    use qtmc_node::node::NodeError;
    use qtmc_node::wallet::build_and_sign_transfer;
    use qtmc_node::{ConsensusError, COINBASE_MATURITY};

    let tmp = TempDir::new("coinbase_maturity");
    let node = ChainNode::open(&tmp.path, NetworkMode::Devnet).expect("open node");
    node.bootstrap_genesis(None).expect("bootstrap devnet");

    // Derive chain_id from the genesis hash so transactions bind to this chain.
    let genesis_block = node
        .storage()
        .get_block_by_height(0)
        .expect("genesis readable")
        .expect("genesis exists");
    let chain_id = chain_id_from_genesis_hash(&genesis_block.hash());

    let pass = "maturity-pass";
    let ks = WalletKeystore::generate(pass).expect("keygen");
    let wallet = ks.decrypt(pass).expect("decrypt");
    let miner = wallet.address().to_string();
    let recipient = derive_address(b"maturity-recipient");

    // Mine blocks 1..=100. Block 1's coinbase is created at height 1, so tip 100 = created + 99.
    for _ in 0..(COINBASE_MATURITY) {
        node.seal_pending_block(&miner).expect("seal");
    }
    assert_eq!(node.get_chain_info().unwrap().tip_height, Some(100));

    let total_100: u64 = (1..=100).map(block_subsidy).sum();
    let bal = node.get_balance(&miner).unwrap();
    assert_eq!(bal.spendable, 0, "created+99: coinbase must be locked");
    assert_eq!(bal.locked, total_100);

    let utxos = node.get_utxos(&miner).unwrap();
    let first = utxos
        .iter()
        .find(|u| u.unlock_height == 1 + COINBASE_MATURITY)
        .expect("block 1 coinbase reports maturity height 101")
        .clone();
    assert_eq!(first.value, block_subsidy(1));

    // Wallet coin selection skips immature coinbase outputs.
    assert!(matches!(
        select_spendable_utxos(&utxos, 100, 1),
        Err(WalletError::InsufficientSpendableBalance { available: 0, .. })
    ));

    // submit_tx rejects a spend of the immature coinbase (bypassing wallet selection).
    let early = build_and_sign_transfer(
        &wallet,
        std::slice::from_ref(&first),
        &recipient,
        COIN_UNIT,
        COIN_UNIT / 100,
        chain_id,
    )
    .expect("tx builds");
    assert!(matches!(
        node.submit_tx(early.clone()),
        Err(NodeError::Consensus(ConsensusError::UtxoLocked {
            unlock_height: 101,
            current_height: 100
        }))
    ));

    // Tip 101 = created + 100: block 1's coinbase matures.
    node.seal_pending_block(&miner).expect("seal 101");
    let bal = node.get_balance(&miner).unwrap();
    assert_eq!(bal.spendable, block_subsidy(1));
    assert_eq!(bal.locked, (2..=101).map(block_subsidy).sum::<u64>());

    let utxos = node.get_utxos(&miner).unwrap();
    let (selected, _) = select_spendable_utxos(&utxos, 101, COIN_UNIT + COIN_UNIT / 100).expect("selects mature coinbase");
    assert_eq!(selected.len(), 1);
    let ok_tx = build_and_sign_transfer(
        &wallet,
        &selected,
        &recipient,
        COIN_UNIT,
        COIN_UNIT / 100,
        chain_id,
    )
    .expect("tx builds");
    node.submit_tx(ok_tx).expect("mature coinbase spend accepted at created+100");
}
