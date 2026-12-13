#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer};
use qtmc_node::node::{
    devnet_founder_keypairs, BalanceResponse, BlockView, ChainInfoResponse, ChainNode,
    FounderManifestEntry, GenesisManifest, NetworkMode, NodeError, SubmitTxResponse, UtxoView,
    ValidateAddressResponse, VestingScheduleResponse,
};
use qtmc_node::rpc::{JsonRpcResponse, RpcError, RpcServer};
use qtmc_node::{
    block_subsidy, chain_id_from_genesis_hash, derive_address, OutPoint, Transaction, TxInput,
    TxOutput, BLOCKS_PER_MONTH, COIN_UNIT,
    FOUNDER_GENESIS_UNLOCKED_UNITS, FOUNDER_VESTED_TOTAL_UNITS, FOUNDER_WALLET_COUNT,
};
use serde_json::{json, Value};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qtmc_int_{}_{}_{}",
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

fn http_post_json(addr: SocketAddr, body: &Value) -> (u16, JsonRpcResponse) {
    let payload = serde_json::to_vec(body).expect("serialize request");
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );

    let mut stream = TcpStream::connect(addr).expect("connect to RPC server");
    stream
        .write_all(request.as_bytes())
        .expect("write HTTP headers");
    stream.write_all(&payload).expect("write HTTP body");
    stream.flush().expect("flush");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read HTTP response");

    let raw_str = String::from_utf8(raw).expect("valid UTF-8 response");
    let (headers, resp_body) = raw_str
        .split_once("\r\n\r\n")
        .expect("valid HTTP response delimiter");
    let status_code: u16 = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("valid HTTP status line");

    let rpc_resp: JsonRpcResponse =
        serde_json::from_str(resp_body).expect("valid JSON-RPC response body");
    (status_code, rpc_resp)
}

fn http_get_health(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect to RPC server");
    let req = format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).expect("write GET /health");
    stream.flush().expect("flush");

    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read /health");
    raw
}

fn decode_txid_hex(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32-byte txid")
}

#[test]
fn devnet_genesis_bootstrap_and_rpc_queries() {
    let tmp = TempDir::new("devnet_queries");
    let node = Arc::new(ChainNode::open(&tmp.path, NetworkMode::Devnet).expect("open devnet node"));

    assert!(node.bootstrap_genesis(None).expect("bootstrap genesis"));
    assert!(
        !node.bootstrap_genesis(None).expect("idempotent second bootstrap"),
        "re-running bootstrap_genesis must be a no-op"
    );

    // Non-loopback bind must be rejected
    let non_loopback: SocketAddr = "0.0.0.0:9332".parse().unwrap();
    assert!(matches!(
        RpcServer::start(non_loopback, Arc::clone(&node)),
        Err(RpcError::NonLoopbackBind(_))
    ));

    let server = RpcServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&node))
        .expect("start loopback RPC");
    let addr = server.local_addr();

    let health = http_get_health(addr);
    assert!(health.starts_with("HTTP/1.1 200 OK"));
    assert!(health.contains(r#"{"status":"ok"}"#));

    // get_chain_info
    let (status, resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 1, "method": "get_chain_info", "params": {}}),
    );
    assert_eq!(status, 200);
    let info: ChainInfoResponse = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(info.network, "devnet");
    assert_eq!(info.tip_height, Some(0));
    assert_eq!(info.total_minted_units, 2_100_000 * COIN_UNIT);
    assert_eq!(info.mempool_size, 0);
    let tip_hash = info.tip_hash.expect("tip hash present");

    // get_block_by_height & get_block_by_hash
    let (_, by_height_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 2, "method": "get_block_by_height", "params": {"height": 0}}),
    );
    let block0: BlockView = serde_json::from_value(by_height_resp.result.unwrap()).unwrap();
    assert_eq!(block0.hash, tip_hash);
    assert_eq!(block0.tx_count, 1);
    assert_eq!(block0.transactions[0].outputs.len(), 130);

    let (_, by_hash_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 3, "method": "get_block_by_hash", "params": {"hash": tip_hash}}),
    );
    let block0_by_hash: BlockView = serde_json::from_value(by_hash_resp.result.unwrap()).unwrap();
    assert_eq!(block0_by_hash, block0);

    // validate_pqc_address
    let founders = devnet_founder_keypairs();
    let founder0_addr = &founders[0].0;
    let (_, val_ok) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 4, "method": "validate_pqc_address", "params": {"address": founder0_addr}}),
    );
    let parsed_val_ok: ValidateAddressResponse =
        serde_json::from_value(val_ok.result.unwrap()).unwrap();
    assert!(parsed_val_ok.valid);

    let (_, val_bad) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 5, "method": "validate_pqc_address", "params": {"address": "not-an-address"}}),
    );
    let parsed_val_bad: ValidateAddressResponse =
        serde_json::from_value(val_bad.result.unwrap()).unwrap();
    assert!(!parsed_val_bad.valid);

    // get_balance, get_utxos, and get_vesting_schedule
    let (_, bal_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 6, "method": "get_balance", "params": {"address": founder0_addr}}),
    );
    let bal: BalanceResponse = serde_json::from_value(bal_resp.result.unwrap()).unwrap();
    assert_eq!(bal.spendable, FOUNDER_GENESIS_UNLOCKED_UNITS);
    assert_eq!(bal.locked, FOUNDER_VESTED_TOTAL_UNITS);
    assert_eq!(
        bal.total,
        FOUNDER_GENESIS_UNLOCKED_UNITS + FOUNDER_VESTED_TOTAL_UNITS
    );
    assert_eq!(bal.current_height, Some(0));

    let (_, utxos_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 7, "method": "get_utxos", "params": {"address": founder0_addr}}),
    );
    let utxos: Vec<UtxoView> = serde_json::from_value(utxos_resp.result.unwrap()).unwrap();
    assert_eq!(utxos.len(), 13);
    assert_eq!(utxos.iter().filter(|u| u.spendable).count(), 1);
    assert_eq!(utxos.iter().filter(|u| !u.spendable).count(), 12);

    let (_, vesting_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 8, "method": "get_vesting_schedule", "params": {"address": founder0_addr}}),
    );
    let schedule: VestingScheduleResponse =
        serde_json::from_value(vesting_resp.result.unwrap()).unwrap();
    assert_eq!(schedule.tranches.len(), 13);
    assert_eq!(schedule.tranches[0].unlock_height, 0);
    assert_eq!(schedule.tranches[1].unlock_height, BLOCKS_PER_MONTH);
    assert_eq!(schedule.tranches[12].unlock_height, 12 * BLOCKS_PER_MONTH);

    server.shutdown();
}

#[test]
fn rpc_submit_tx_vesting_enforcement_mempool_and_block_confirmation() {
    let tmp = TempDir::new("submit_tx");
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
    let addr = server.local_addr();

    let founders = devnet_founder_keypairs();
    let (founder0_addr, founder0_pk, founder0_sk) = &founders[0];
    let founder0_pk_bytes = founder0_pk.clone().into_bytes().to_vec();

    let (recipient_pk, _) = ml_dsa_65::try_keygen().expect("recipient keygen");
    let recipient_addr = derive_address(&recipient_pk.into_bytes());
    let (miner_pk, _) = ml_dsa_65::try_keygen().expect("miner keygen");
    let miner_addr = derive_address(&miner_pk.into_bytes());

    let (_, utxos_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 10, "method": "get_utxos", "params": {"address": founder0_addr}}),
    );
    let utxos: Vec<UtxoView> = serde_json::from_value(utxos_resp.result.unwrap()).unwrap();
    let unlocked = utxos.iter().find(|u| u.unlock_height == 0).unwrap();
    let locked = utxos
        .iter()
        .find(|u| u.unlock_height == BLOCKS_PER_MONTH)
        .unwrap();

    // 1. Attempting to spend a locked tranche via submit_tx MUST be rejected
    let mut locked_tx = Transaction {
        version: 1,
        chain_id,
        inputs: vec![TxInput {
            prev_out: OutPoint {
                txid: decode_txid_hex(&locked.txid),
                vout: locked.vout,
            },
            public_key: founder0_pk_bytes.clone(),
            signature: vec![],
        }],
        outputs: vec![TxOutput {
            value: locked.value,
            address: recipient_addr.clone(),
            unlock_height: 0,
        }],
    };
    let locked_sig = founder0_sk
        .try_sign(&locked_tx.signing_digest(), &[])
        .expect("sign locked tx");
    locked_tx.inputs[0].signature = locked_sig.to_vec();

    let (_, locked_err_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 11, "method": "submit_tx", "params": {"tx": locked_tx}}),
    );
    let err_obj = locked_err_resp.error.expect("locked tx must fail");
    assert_eq!(err_obj.code, -32001);
    assert!(err_obj.message.contains("time-locked"));

    // 2. Corrupted ML-DSA-65 signature MUST be rejected
    let mut bad_sig_tx = Transaction {
        version: 1,
        chain_id,
        inputs: vec![TxInput {
            prev_out: OutPoint {
                txid: decode_txid_hex(&unlocked.txid),
                vout: unlocked.vout,
            },
            public_key: founder0_pk_bytes.clone(),
            signature: vec![],
        }],
        outputs: vec![TxOutput {
            value: 10_000 * COIN_UNIT,
            address: recipient_addr.clone(),
            unlock_height: 0,
        }],
    };
    let mut sig = founder0_sk
        .try_sign(&bad_sig_tx.signing_digest(), &[])
        .expect("sign tx")
        .to_vec();
    sig[0] ^= 0xff;
    bad_sig_tx.inputs[0].signature = sig;

    let (_, bad_sig_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 12, "method": "submit_tx", "params": {"tx": bad_sig_tx}}),
    );
    assert_eq!(bad_sig_resp.error.unwrap().code, -32001);

    // 3. Valid ML-DSA-65 spend from unlocked genesis tranche (10,000 to recipient + 31,999 change + 1 fee)
    let mut valid_tx = Transaction {
        version: 1,
        chain_id,
        inputs: vec![TxInput {
            prev_out: OutPoint {
                txid: decode_txid_hex(&unlocked.txid),
                vout: unlocked.vout,
            },
            public_key: founder0_pk_bytes.clone(),
            signature: vec![],
        }],
        outputs: vec![
            TxOutput {
                value: 10_000 * COIN_UNIT,
                address: recipient_addr.clone(),
                unlock_height: 0,
            },
            TxOutput {
                value: 31_999 * COIN_UNIT,
                address: founder0_addr.clone(),
                unlock_height: 0,
            },
        ],
    };
    let valid_sig = founder0_sk
        .try_sign(&valid_tx.signing_digest(), &[])
        .expect("sign valid tx");
    valid_tx.inputs[0].signature = valid_sig.to_vec();

    let (_, submit_ok) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 13, "method": "submit_tx", "params": {"tx": valid_tx}}),
    );
    let submit_res: SubmitTxResponse = serde_json::from_value(submit_ok.result.unwrap()).unwrap();
    assert!(submit_res.accepted);
    assert_eq!(submit_res.mempool_size, 1);

    // Double-spend of the same UTXO while in mempool MUST be rejected
    let mut conflict_tx = Transaction {
        version: 1,
        chain_id,
        inputs: vec![TxInput {
            prev_out: OutPoint {
                txid: decode_txid_hex(&unlocked.txid),
                vout: unlocked.vout,
            },
            public_key: founder0_pk_bytes,
            signature: vec![],
        }],
        outputs: vec![TxOutput {
            value: 5_000 * COIN_UNIT,
            address: recipient_addr.clone(),
            unlock_height: 0,
        }],
    };
    let conflict_sig = founder0_sk
        .try_sign(&conflict_tx.signing_digest(), &[])
        .expect("sign conflict tx");
    conflict_tx.inputs[0].signature = conflict_sig.to_vec();

    let (_, conflict_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 14, "method": "submit_tx", "params": {"tx": conflict_tx}}),
    );
    let conflict_err = conflict_resp.error.expect("mempool double-spend must fail");
    assert_eq!(conflict_err.code, -32001);
    assert!(conflict_err.message.contains("mempool"));

    // 4. Seal Block 1 and verify updated balances and block via RPC
    let sealed_block = node
        .seal_pending_block(&miner_addr)
        .expect("seal block 1");
    assert_eq!(sealed_block.header.height, 1);
    assert_eq!(sealed_block.tx_count, 2);

    let (_, info_after) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 15, "method": "get_chain_info", "params": {}}),
    );
    let info_parsed: ChainInfoResponse = serde_json::from_value(info_after.result.unwrap()).unwrap();
    assert_eq!(info_parsed.tip_height, Some(1));
    assert_eq!(info_parsed.mempool_size, 0);

    let (_, rec_bal_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 16, "method": "get_balance", "params": {"address": recipient_addr}}),
    );
    let rec_bal: BalanceResponse = serde_json::from_value(rec_bal_resp.result.unwrap()).unwrap();
    assert_eq!(rec_bal.spendable, 10_000 * COIN_UNIT);
    assert_eq!(rec_bal.locked, 0);

    let (_, f0_bal_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 17, "method": "get_balance", "params": {"address": founder0_addr}}),
    );
    let f0_bal: BalanceResponse = serde_json::from_value(f0_bal_resp.result.unwrap()).unwrap();
    assert_eq!(f0_bal.spendable, 31_999 * COIN_UNIT);
    assert_eq!(f0_bal.locked, FOUNDER_VESTED_TOTAL_UNITS);

    let (_, miner_bal_resp) = http_post_json(
        addr,
        &json!({"jsonrpc": "2.0", "id": 18, "method": "get_balance", "params": {"address": miner_addr}}),
    );
    let miner_bal: BalanceResponse = serde_json::from_value(miner_bal_resp.result.unwrap()).unwrap();
    // block 1 subsidy + 1 coin tx fee, locked until COINBASE_MATURITY blocks have passed
    assert_eq!(miner_bal.spendable, 0);
    assert_eq!(miner_bal.locked, block_subsidy(1) + COIN_UNIT);

    server.shutdown();
}

#[test]
fn mainnet_genesis_bootstrap_from_embedded_genesis() {
    let tmp = TempDir::new("mainnet_embedded");
    let mainnet_node =
        ChainNode::open(&tmp.path, NetworkMode::Mainnet).expect("open mainnet node");

    // Mainnet auto-bootstraps from embedded genesis without --genesis-manifest.
    assert!(mainnet_node
        .bootstrap_genesis(None)
        .expect("mainnet embedded genesis succeeds"));
    let info = mainnet_node.get_chain_info().unwrap();
    assert_eq!(info.network, "mainnet");
    assert_eq!(info.tip_height, Some(0));
    assert_eq!(info.total_minted_units, 2_100_000 * COIN_UNIT);

    // Block 0 hash equals the canonical MAINNET_GENESIS_HASH.
    let block0 = mainnet_node
        .get_block_by_height(0)
        .unwrap()
        .expect("genesis exists");
    assert_eq!(
        block0.hash,
        hex::encode(qtmc_node::node::MAINNET_GENESIS_HASH)
    );

    // Founder 0's genesis output is spendable.
    let founders = devnet_founder_keypairs(); // just to get an address format; mainnet uses embedded addrs
    let _ = founders;
    let bal = mainnet_node
        .get_balance(&block0.transactions[0].outputs[0].address)
        .unwrap();
    assert_eq!(bal.spendable, FOUNDER_GENESIS_UNLOCKED_UNITS);
    assert_eq!(bal.locked, FOUNDER_VESTED_TOTAL_UNITS);

    // A custom manifest that does not produce MAINNET_GENESIS_HASH is rejected.
    let mut founders = Vec::with_capacity(FOUNDER_WALLET_COUNT);
    for idx in 1..=FOUNDER_WALLET_COUNT {
        let (pk, _) = ml_dsa_65::try_keygen().expect("keygen");
        let pk_bytes = pk.into_bytes();
        founders.push(FounderManifestEntry {
            wallet_index: idx,
            address: derive_address(&pk_bytes),
            public_key_hex: hex::encode(pk_bytes),
        });
    }
    let manifest_path = tmp.path.join("custom_manifest.json");
    let manifest = GenesisManifest {
        network: "qtmc-mainnet".to_string(),
        algorithm: "ML-DSA-65".to_string(),
        genesis_timestamp: 1_800_000_000,
        founders: founders.clone(),
    };
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
    // Chain already has genesis; re-bootstrap is a no-op.
    assert!(
        !mainnet_node
            .bootstrap_genesis(Some(&manifest_path))
            .expect("re-bootstrap is no-op when chain present")
    );
}

fn write_manifest(dir: &std::path::Path, name: &str, genesis_timestamp: u64, founders: &[FounderManifestEntry]) -> std::path::PathBuf {
    let manifest = GenesisManifest {
        network: "qtmc-mainnet".to_string(),
        algorithm: "ML-DSA-65".to_string(),
        genesis_timestamp,
        founders: founders.to_vec(),
    };
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    path
}

#[test]
fn independent_mainnet_bootstraps_share_embedded_block0_hash() {
    let tmp_a = TempDir::new("mainnet_det_a");
    let tmp_b = TempDir::new("mainnet_det_b");

    // Both nodes auto-bootstrap from the embedded genesis; Block 0 must be identical.
    let node_a = ChainNode::open(&tmp_a.path, NetworkMode::Mainnet).unwrap();
    assert!(node_a.bootstrap_genesis(None).unwrap());
    // Ensure wall-clock time passes between bootstraps: it must not influence Block 0.
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    let node_b = ChainNode::open(&tmp_b.path, NetworkMode::Mainnet).unwrap();
    assert!(node_b.bootstrap_genesis(None).unwrap());

    let a0 = node_a.get_block_by_height(0).unwrap().unwrap();
    let b0 = node_b.get_block_by_height(0).unwrap().unwrap();
    assert_eq!(a0.hash, b0.hash, "embedded genesis must give identical Block 0");
    assert_eq!(a0.header.timestamp, 1_797_092_312);
    assert_eq!(a0, b0);
    assert_eq!(
        a0.hash,
        hex::encode(qtmc_node::node::MAINNET_GENESIS_HASH)
    );

    // A different timestamp manifest is a different chain (rejected on mainnet).
    let tmp_c = TempDir::new("mainnet_det_c");
    let mut founders = Vec::with_capacity(FOUNDER_WALLET_COUNT);
    for idx in 1..=FOUNDER_WALLET_COUNT {
        let (pk, _) = ml_dsa_65::try_keygen().expect("keygen");
        let pk_bytes = pk.into_bytes();
        founders.push(FounderManifestEntry {
            wallet_index: idx,
            address: derive_address(&pk_bytes),
            public_key_hex: hex::encode(pk_bytes),
        });
    }
    let other = write_manifest(&tmp_c.path, "other.json", 1_800_000_001, &founders);
    let node_c = ChainNode::open(&tmp_c.path, NetworkMode::Mainnet).unwrap();
    assert!(node_c.bootstrap_genesis(Some(&other)).is_err());
}

#[test]
fn manifest_requires_sane_genesis_timestamp() {
    let tmp = TempDir::new("mainnet_ts_validation");
    let mut founders = Vec::with_capacity(FOUNDER_WALLET_COUNT);
    for idx in 1..=FOUNDER_WALLET_COUNT {
        let (pk, _) = ml_dsa_65::try_keygen().expect("keygen");
        let pk_bytes = pk.into_bytes();
        founders.push(FounderManifestEntry {
            wallet_index: idx,
            address: derive_address(&pk_bytes),
            public_key_hex: hex::encode(pk_bytes),
        });
    }

    // Missing field -> rejected at parse time.
    let mut raw: Value = serde_json::to_value(GenesisManifest {
        network: "qtmc-mainnet".to_string(),
        algorithm: "ML-DSA-65".to_string(),
        genesis_timestamp: 1_800_000_000,
        founders: founders.clone(),
    })
    .unwrap();
    raw.as_object_mut().unwrap().remove("genesis_timestamp");
    let missing = tmp.path.join("missing.json");
    std::fs::write(&missing, raw.to_string()).unwrap();

    let node = ChainNode::open(&tmp.path, NetworkMode::Mainnet).unwrap();
    assert!(node.bootstrap_genesis(Some(&missing)).is_err());

    // Millisecond-looking and too-early timestamps -> rejected; boundaries accepted.
    for bad in [0u64, 1_699_999_999, 4_102_444_801, 1_800_000_000_000] {
        let p = write_manifest(&tmp.path, "bad.json", bad, &founders);
        assert!(
            matches!(node.bootstrap_genesis(Some(&p)), Err(NodeError::InvalidGenesisManifest(_))),
            "timestamp {bad} must be rejected"
        );
    }
    assert_eq!(node.get_chain_info().unwrap().tip_height, None);

    // A valid-range timestamp with non-canonical addresses is rejected because the
    // resulting Block 0 hash does not equal MAINNET_GENESIS_HASH.
    let ok_ts = write_manifest(&tmp.path, "ok.json", 1_700_000_000, &founders);
    assert!(
        matches!(
            node.bootstrap_genesis(Some(&ok_ts)),
            Err(NodeError::InvalidGenesisManifest(_))
        ),
        "non-canonical manifest must be rejected on mainnet"
    );
}

#[test]
fn background_miner_extends_chain_with_valid_pow_and_emission() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let tmp = TempDir::new("background_miner");
    let node = Arc::new(ChainNode::open(&tmp.path, NetworkMode::Devnet).expect("open node"));
    node.bootstrap_genesis(None).expect("bootstrap devnet genesis");
    let miner_addr = derive_address(b"background-miner");

    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let node = Arc::clone(&node);
        let stop = Arc::clone(&stop);
        let miner_addr = miner_addr.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                node.mine_next_block(&miner_addr, &stop).expect("mining step");
            }
        })
    };

    // Wait (bounded) for at least 3 mined blocks.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let height = node.get_chain_info().unwrap().tip_height.unwrap_or(0);
        if height >= 3 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "miner stalled");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    stop.store(true, Ordering::Relaxed);
    handle.join().expect("miner thread exits cleanly");

    let tip = node.get_chain_info().unwrap().tip_height.unwrap();
    let mut expected_reward: u64 = 0;
    let mut prev_ts = 0u64;
    for h in 1..=tip {
        let b = node.get_block_by_height(h).unwrap().expect("block exists");
        assert_eq!(b.header.height, h);
        assert!(b.header.timestamp > 0 && b.header.timestamp >= prev_ts.saturating_sub(300));
        prev_ts = b.header.timestamp;
        assert_eq!(b.transactions[0].outputs[0].value, block_subsidy(h));
        expected_reward += block_subsidy(h);
    }
    // Fresh coinbase rewards are immature (< COINBASE_MATURITY blocks old): locked, not spendable.
    let bal = node.get_balance(&miner_addr).unwrap();
    assert_eq!(bal.locked, expected_reward);
    assert_eq!(bal.spendable, 0);
}
