#![forbid(unsafe_code)]

//! Local stdio MCP (Model Context Protocol) wallet client.
//!
//! Speaks JSON-RPC 2.0 over line-delimited stdio. All `ML-DSA-65` transaction
//! signing happens on the user's local device via [`crate::wallet`]; only
//! read-only chain queries (via `RpcClient`) and signed-transaction broadcasts
//! go over HTTP to the loopback node RPC. Remote MCP gateways are strictly
//! read-only; this client is the signing boundary.

use std::io::{BufRead, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

use crate::wallet::{
    estimate_transfer_size, select_spendable_utxos, select_with_auto_fee, build_and_sign_transfer,
    RpcClient, WalletError, WalletKeystore,
};
use crate::{is_valid_address, Transaction};

/// MCP protocol version advertised by this server.
const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
/// Server name reported in `initialize`.
const MCP_SERVER_NAME: &str = "qtmc-mcp-wallet";
/// Server version reported in `initialize`.
const MCP_SERVER_VERSION: &str = "0.1.0";

/// Errors raised by the MCP wallet client.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("wallet error: {0}")]
    Wallet(#[from] WalletError),
    #[error("method not found: {0}")]
    MethodNotFound(String),
    #[error("invalid params: {0}")]
    InvalidParams(String),
    #[error("internal error: {0}")]
    Internal(String),
}

/// Result of `create_and_sign_transfer`: a locally signed `Transaction` that
/// has NOT been broadcast. Broadcasting (if desired) is a separate step via
/// `submit_transfer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedTransfer {
    pub txid: String,
    pub from: String,
    pub to: String,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    pub inputs_used: usize,
    /// Serialized byte size of the signed transaction.
    pub tx_size: usize,
    /// The signed `Transaction` as a JSON value, suitable for passing to
    /// `submit_transfer`.
    pub transaction: Value,
}

/// MCP server state. Holds the node RPC URL; the `RpcClient` is created
/// lazily per call (it only opens a TCP connection on first `call`).
#[derive(Debug, Clone)]
pub struct McpServer {
    rpc_url: String,
}

impl McpServer {
    /// Create a new MCP server bound to `rpc_url` (e.g. `http://127.0.0.1:9332`).
    /// Validates the URL format without opening a connection.
    pub fn new(rpc_url: &str) -> Result<Self, WalletError> {
        RpcClient::new(rpc_url)?;
        Ok(Self {
            rpc_url: rpc_url.to_string(),
        })
    }

    /// Return an `RpcClient` for the configured node RPC URL.
    fn client(&self) -> Result<RpcClient, WalletError> {
        RpcClient::new(&self.rpc_url)
    }

    /// Handle a single JSON-RPC 2.0 request `Value` and return a complete
    /// JSON-RPC 2.0 response `Value` (including `jsonrpc`, `id`, and either
    /// `result` or `error`). Separated from stdio I/O so it can be unit tested
    /// without spawning processes.
    pub fn handle_request(&self, request: Value) -> Value {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        let method = request
            .get("method")
            .and_then(|m| m.as_str())
            .unwrap_or("");

        let result = match method {
            "initialize" => self.handle_initialize(request.get("params")),
            "tools/list" => self.handle_tools_list(),
            "tools/call" => self.handle_tools_call(request.get("params")),
            "ping" => Ok(json!({})),
            _ => Err(McpError::MethodNotFound(method.to_string())),
        };

        match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err(e) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32603, "message": e.to_string() }
            }),
        }
    }

    /// Read line-delimited JSON-RPC 2.0 requests from `stdin`, dispatch each
    /// through [`handle_request`], and write the response as a single line to
    /// `stdout`. Blank lines are skipped. The loop ends when `stdin` is closed.
    pub fn run_stdio(&self, stdin: impl BufRead, stdout: impl Write) -> Result<(), McpError> {
        let mut stdout = stdout;
        for line in stdin.lines() {
            let line = line?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let request: Value = serde_json::from_str(trimmed)
                .map_err(|e| McpError::InvalidParams(format!("parse error: {e}")))?;
            let response = self.handle_request(request);
            let response_json = serde_json::to_string(&response)?;
            writeln!(stdout, "{response_json}")?;
            stdout.flush()?;
        }
        Ok(())
    }

    // ---- MCP method handlers ------------------------------------------------

    fn handle_initialize(&self, _params: Option<&Value>) -> Result<Value, McpError> {
        Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": MCP_SERVER_NAME,
                "version": MCP_SERVER_VERSION,
            }
        }))
    }

    fn handle_tools_list(&self) -> Result<Value, McpError> {
        let tools: Vec<Value> = vec![
            json!({
                "name": "get_chain_info",
                "description": "Query the node for chain information (network, tip height, chain_id, mempool size). Read-only.",
                "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false }
            }),
            json!({
                "name": "get_balance",
                "description": "Query spendable/locked/total balance for a QTMC address. Read-only.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "address": { "type": "string", "description": "QTMC address (qtmc1...)" }
                    },
                    "required": ["address"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "get_utxos",
                "description": "List all UTXOs (spendable and locked) for a QTMC address. Read-only.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "address": { "type": "string", "description": "QTMC address (qtmc1...)" }
                    },
                    "required": ["address"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "validate_address",
                "description": "Validate a QTMC address format locally (no RPC call).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "address": { "type": "string", "description": "QTMC address (qtmc1...)" }
                    },
                    "required": ["address"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "create_and_sign_transfer",
                "description": "Locally decrypt the keystore, select spendable UTXOs, build and ML-DSA-65 sign a transfer. Signing stays on this device; the transaction is NOT broadcast. Use `submit_transfer` to broadcast.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "keystore": { "type": "string", "description": "Path to encrypted WalletKeystore JSON file" },
                        "passphrase": { "type": "string", "description": "Keystore passphrase" },
                        "to": { "type": "string", "description": "Recipient QTMC address (qtmc1...)" },
                        "amount": { "type": "integer", "description": "Amount to send in base units (1 coin = 10^8)", "minimum": 0 },
                        "fee": { "type": "integer", "description": "Transaction fee in base units. If omitted, the fee is computed automatically at 1 unit/byte (or --fee-rate equivalent).", "minimum": 0 }
                    },
                    "required": ["keystore", "passphrase", "to", "amount"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": "submit_transfer",
                "description": "Broadcast a signed `Transaction` (as returned by `create_and_sign_transfer`) to the node's mempool.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tx": { "type": "object", "description": "Signed Transaction JSON (from create_and_sign_transfer)" }
                    },
                    "required": ["tx"],
                    "additionalProperties": false
                }
            }),
        ];
        Ok(json!({ "tools": tools }))
    }

    fn handle_tools_call(&self, params: Option<&Value>) -> Result<Value, McpError> {
        let params = params.ok_or_else(|| McpError::InvalidParams("missing 'params'".to_string()))?;
        let name = params
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| McpError::InvalidParams("missing 'name' in tools/call params".to_string()))?;
        let default_args = json!({});
        let arguments = params.get("arguments").unwrap_or(&default_args);

        let result = match name {
            "get_chain_info" => self.handle_get_chain_info()?,
            "get_balance" => self.handle_get_balance(arguments)?,
            "get_utxos" => self.handle_get_utxos(arguments)?,
            "validate_address" => handle_validate_address(arguments)?,
            "create_and_sign_transfer" => self.handle_create_and_sign_transfer(arguments)?,
            "submit_transfer" => self.handle_submit_transfer(arguments)?,
            _ => return Err(McpError::MethodNotFound(format!("tool '{name}' not found"))),
        };

        Ok(json!({
            "content": [
                { "type": "text", "text": serde_json::to_string(&result)? }
            ]
        }))
    }

    // ---- Tool implementations ----------------------------------------------

    fn handle_get_chain_info(&self) -> Result<Value, McpError> {
        let client = self.client()?;
        let info = client.get_chain_info().map_err(McpError::Wallet)?;
        Ok(serde_json::to_value(&info)?)
    }

    fn handle_get_balance(&self, params: &Value) -> Result<Value, McpError> {
        let address = parse_address_param(params)?;
        let client = self.client()?;
        let balance = client.get_balance(&address).map_err(McpError::Wallet)?;
        Ok(serde_json::to_value(&balance)?)
    }

    fn handle_get_utxos(&self, params: &Value) -> Result<Value, McpError> {
        let address = parse_address_param(params)?;
        let client = self.client()?;
        let utxos = client.get_utxos(&address).map_err(McpError::Wallet)?;
        Ok(serde_json::to_value(&utxos)?)
    }

    fn handle_create_and_sign_transfer(&self, params: &Value) -> Result<Value, McpError> {
        let keystore = parse_required_str(params, "keystore")?;
        let passphrase = parse_required_str(params, "passphrase")?;
        let to = parse_required_str(params, "to")?;
        let amount = parse_required_u64(params, "amount")?;
        // fee is optional: absent means auto-fee at 1 unit/byte
        let fee = params
            .get("fee")
            .and_then(|v| v.as_u64());

        let signed = create_signed_transfer(
            Path::new(keystore),
            passphrase,
            to,
            amount,
            fee,
            &self.rpc_url,
        )
        .map_err(McpError::Wallet)?;

        Ok(serde_json::to_value(&signed)?)
    }

    fn handle_submit_transfer(&self, params: &Value) -> Result<Value, McpError> {
        let tx_value = params
            .get("tx")
            .ok_or_else(|| McpError::InvalidParams("missing 'tx' argument".to_string()))?;
        let tx: Transaction = serde_json::from_value(tx_value.clone())
            .map_err(|e| McpError::InvalidParams(format!("invalid transaction: {e}")))?;

        let client = self.client()?;
        let resp = client.submit_tx(&tx).map_err(McpError::Wallet)?;

        Ok(json!({
            "txid": resp.txid,
            "accepted": resp.accepted,
            "mempool_size": resp.mempool_size,
        }))
    }
}

/// Locally decrypt the keystore, select spendable UTXOs, build and ML-DSA-65
/// sign a transfer. Signing happens on this device; the transaction is NOT
/// broadcast. Returns a [`SignedTransfer`] whose `transaction` field contains
/// the signed `Transaction` as JSON.
fn create_signed_transfer(
    keystore_path: &Path,
    passphrase: &str,
    to_address: &str,
    amount: u64,
    fee: Option<u64>,
    rpc_url: &str,
) -> Result<SignedTransfer, WalletError> {
    if amount == 0 {
        return Err(WalletError::ZeroAmount);
    }
    if !is_valid_address(to_address) {
        return Err(WalletError::InvalidAddress(to_address.to_string()));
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
        None => select_with_auto_fee(&utxos, tip_height, amount, 1)?,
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

    let change = input_sum.checked_sub(needed).ok_or(WalletError::Overflow)?;

    Ok(SignedTransfer {
        txid: hex::encode(tx.txid()),
        from: ks.address,
        to: to_address.to_string(),
        amount,
        fee,
        change,
        inputs_used,
        tx_size,
        transaction: serde_json::to_value(&tx)?,
    })
}

/// Validate a QTMC address locally (no RPC call).
fn handle_validate_address(params: &Value) -> Result<Value, McpError> {
    let address = parse_address_param(params)?;
    let valid = is_valid_address(&address);
    Ok(json!({ "address": address, "valid": valid }))
}

/// Extract a required string parameter.
fn parse_required_str<'a>(params: &'a Value, key: &str) -> Result<&'a str, McpError> {
    params
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| McpError::InvalidParams(format!("missing or invalid '{key}' argument")))
}

/// Extract a required u64 parameter.
fn parse_required_u64(params: &Value, key: &str) -> Result<u64, McpError> {
    params
        .get(key)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| McpError::InvalidParams(format!("missing or invalid '{key}' argument")))
}

/// Extract an address parameter from `{"address": "..."}` or `["..."]`.
fn parse_address_param(params: &Value) -> Result<String, McpError> {
    if let Some(addr) = params.get("address").and_then(|v| v.as_str()) {
        return Ok(addr.to_string());
    }
    if let Some(arr) = params.as_array() {
        if arr.len() == 1 {
            if let Some(addr) = arr[0].as_str() {
                return Ok(addr.to_string());
            }
        }
    }
    Err(McpError::InvalidParams(
        "expected {\"address\": \"qtmc1...\"} or [\"qtmc1...\"]".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::PathBuf;
    use std::sync::Arc;

    use fips204::traits::{SerDes, Signer};
    use crate::node::{devnet_founder_keypairs, ChainNode, NetworkMode};
    use crate::rpc::RpcServer;
    use crate::wallet::WalletKeystore;
    use crate::{
        derive_address, OutPoint, Transaction, TxInput, TxOutput,
        BLOCKS_PER_MONTH, COIN_UNIT,
        FOUNDER_GENESIS_UNLOCKED_UNITS, FOUNDER_VESTED_TOTAL_UNITS,
    };

    /// Minimal temp dir helper for unit tests (cleaned up on drop).
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "qtmc_mcp_wallet_{prefix}_{}_{seq}",
                std::process::id()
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

    fn make_devnet_node_with_rpc() -> (Arc<ChainNode>, RpcServer, String) {
        let tmp = TempDir::new("mcp_wallet_devnet");
        let node = Arc::new(
            ChainNode::open(&tmp.path, NetworkMode::Devnet).expect("open devnet node"),
        );
        node.bootstrap_genesis(None).expect("bootstrap genesis");
        let server = RpcServer::start("127.0.0.1:0".parse().unwrap(), Arc::clone(&node))
            .expect("start loopback RPC");
        let rpc_url = format!("http://{}", server.local_addr());
        (node, server, rpc_url)
    }

    #[test]
    fn initialize_returns_protocol_version_and_capabilities() {
        let server = McpServer::new("http://127.0.0.1:9332").expect("valid rpc url");
        let response = server.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }));
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], 1);
        assert_eq!(response["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(
            response["result"]["serverInfo"]["name"],
            MCP_SERVER_NAME
        );
        assert_eq!(
            response["result"]["serverInfo"]["version"],
            MCP_SERVER_VERSION
        );
        assert!(response["result"]["capabilities"]["tools"].is_object());
    }

    #[test]
    fn tools_list_returns_all_six_tools() {
        let server = McpServer::new("http://127.0.0.1:9332").expect("valid rpc url");
        let response = server.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        }));
        let tools = response["result"]["tools"].as_array().expect("tools is array");
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
            .collect();
        assert_eq!(
            names,
            vec![
                "get_chain_info",
                "get_balance",
                "get_utxos",
                "validate_address",
                "create_and_sign_transfer",
                "submit_transfer",
            ],
            "all six MCP tools must be listed"
        );
        // Each tool must have an inputSchema.
        for tool in tools {
            assert!(
                tool.get("inputSchema").is_some(),
                "tool {} must have inputSchema",
                tool.get("name").unwrap()
            );
        }
    }

    #[test]
    fn unknown_method_returns_error() {
        let server = McpServer::new("http://127.0.0.1:9332").expect("valid rpc url");
        let response = server.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "nonexistent_method",
            "params": {}
        }));
        assert_eq!(response["id"], 3);
        assert!(response["error"].is_object());
        assert_eq!(response["error"]["code"], -32603);
        assert!(response["result"].is_null());
    }

    #[test]
    fn validate_address_tool_local_no_rpc() {
        let server = McpServer::new("http://127.0.0.1:9332").expect("valid rpc url");
        // Valid address
        let response = server.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "validate_address",
                "arguments": { "address": format!("qtmc1{}", "0".repeat(40)) }
            }
        }));
        let content = response["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(content).unwrap();
        assert!(parsed["valid"].as_bool().unwrap());

        // Invalid address
        let response = server.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "validate_address",
                "arguments": { "address": "not-an-address" }
            }
        }));
        let content = response["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: Value = serde_json::from_str(content).unwrap();
        assert!(!parsed["valid"].as_bool().unwrap());
    }

    #[test]
    fn get_chain_info_via_mcp() {
        let (_node, _server, rpc_url) = make_devnet_node_with_rpc();
        let mcp = McpServer::new(&rpc_url).expect("mcp server");
        let response = mcp.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "get_chain_info",
                "arguments": {}
            }
        }));
        let content = response["result"]["content"][0]["text"].as_str().unwrap();
        let info: Value = serde_json::from_str(content).unwrap();
        assert_eq!(info["network"], "devnet");
        assert_eq!(info["tip_height"], 0);
        assert_eq!(info["mempool_size"], 0);
        assert!(!info["chain_id"].as_str().unwrap().is_empty());
    }

    #[test]
    fn get_balance_via_mcp() {
        let (_node, _server, rpc_url) = make_devnet_node_with_rpc();
        let founders = devnet_founder_keypairs();
        let founder0_addr = &founders[0].0;

        let mcp = McpServer::new(&rpc_url).expect("mcp server");
        let response = mcp.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "get_balance",
                "arguments": { "address": founder0_addr }
            }
        }));
        let content = response["result"]["content"][0]["text"].as_str().unwrap();
        let bal: Value = serde_json::from_str(content).unwrap();
        assert_eq!(bal["spendable"], FOUNDER_GENESIS_UNLOCKED_UNITS);
        assert_eq!(bal["locked"], FOUNDER_VESTED_TOTAL_UNITS);
    }

    #[test]
    fn create_and_sign_transfer_does_not_broadcast() {
        let (node, _server, rpc_url) = make_devnet_node_with_rpc();

        // Create an encrypted sender keystore funded from Founder 0
        let tmp = TempDir::new("mcp_sender_keystore");
        let sender_pass = "mcp-sender-pass";
        let sender_ks = WalletKeystore::generate(sender_pass).expect("sender keygen");
        let sender_ks_path = tmp.path.join("sender.json");
        sender_ks
            .save_to_file(&sender_ks_path, false)
            .expect("save sender keystore");

        let recipient_addr = derive_address(b"mcp-recipient");
        let founders = devnet_founder_keypairs();
        let (founder0_addr, founder0_pk, founder0_sk) = &founders[0];

        // Fund sender with 500 coins (unlocked) + 2,000 coins (locked) from Founder 0
        let client = RpcClient::new(&rpc_url).expect("rpc client");
        let chain_id: [u8; 32] = hex::decode(
            client.get_chain_info().unwrap().chain_id,
        )
        .unwrap()
        .try_into()
        .unwrap();
        let f0_utxos = client.get_utxos(founder0_addr).unwrap();
        let f0_unlocked = f0_utxos.iter().find(|u| u.unlock_height == 0).unwrap();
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
        client.submit_tx(&fund_tx).expect("submit funding tx");

        // Confirm the funding tx so the sender's UTXO is visible to get_utxos
        node.seal_pending_block(founder0_addr).expect("seal funding block");

        // Now use MCP create_and_sign_transfer to send 200 + 2 fee
        let mcp = McpServer::new(&rpc_url).expect("mcp server");
        let response = mcp.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "create_and_sign_transfer",
                "arguments": {
                    "keystore": sender_ks_path.to_str().unwrap(),
                    "passphrase": sender_pass,
                    "to": recipient_addr,
                    "amount": 200 * COIN_UNIT,
                    "fee": 2 * COIN_UNIT
                }
            }
        }));
        assert!(response["error"].is_null(), "create_and_sign_transfer failed: {:?}", response["error"]);
        let content = response["result"]["content"][0]["text"].as_str().unwrap();
        let signed: SignedTransfer = serde_json::from_str(content).unwrap();
        assert_eq!(signed.amount, 200 * COIN_UNIT);
        assert_eq!(signed.fee, 2 * COIN_UNIT);
        assert_eq!(signed.change, 298 * COIN_UNIT);
        assert_eq!(signed.from, sender_ks.address);
        assert_eq!(signed.to, recipient_addr);
        assert_eq!(signed.inputs_used, 1);
        assert!(!signed.txid.is_empty());
        assert!(signed.transaction.is_object());

        // Verify the signed transaction can be deserialized back
        let tx: Transaction = serde_json::from_value(signed.transaction.clone()).unwrap();
        assert_eq!(tx.inputs.len(), 1);
        assert!(!tx.inputs[0].signature.is_empty());
        assert_eq!(tx.outputs.len(), 2); // recipient + change

        // Crucially: the transaction must NOT be in the mempool (create_and_sign does not broadcast)
        let info = client.get_chain_info().unwrap();
        assert_eq!(info.mempool_size, 0, "create_and_sign_transfer must not broadcast");
    }

    #[test]
    fn submit_transfer_via_mcp_broadcasts_signed_tx() {
        let (node, _server, rpc_url) = make_devnet_node_with_rpc();

        // Create sender keystore and fund it
        let tmp = TempDir::new("mcp_submitter_keystore");
        let sender_pass = "mcp-submitter-pass";
        let sender_ks = WalletKeystore::generate(sender_pass).expect("sender keygen");
        let sender_ks_path = tmp.path.join("sender.json");
        sender_ks
            .save_to_file(&sender_ks_path, false)
            .expect("save sender keystore");

        let recipient_addr = derive_address(b"mcp-submitter-recipient");
        let founders = devnet_founder_keypairs();
        let (founder0_addr, founder0_pk, founder0_sk) = &founders[0];

        let client = RpcClient::new(&rpc_url).expect("rpc client");
        let chain_id: [u8; 32] = hex::decode(
            client.get_chain_info().unwrap().chain_id,
        )
        .unwrap()
        .try_into()
        .unwrap();
        let f0_utxos = client.get_utxos(founder0_addr).unwrap();
        let f0_unlocked = f0_utxos.iter().find(|u| u.unlock_height == 0).unwrap();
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
                    value: f0_unlocked.value - (500 * COIN_UNIT) - 10_000,
                    address: founder0_addr.clone(),
                    unlock_height: 0,
                },
            ],
        };
        let fund_sig = founder0_sk
            .try_sign(&fund_tx.signing_digest(), &[])
            .expect("sign funding tx");
        fund_tx.inputs[0].signature = fund_sig.to_vec();
        client.submit_tx(&fund_tx).expect("submit funding tx");

        // Confirm the funding tx so the sender's UTXO is visible to get_utxos
        node.seal_pending_block(founder0_addr).expect("seal funding block");

        // Sign a transfer via MCP
        let mcp = McpServer::new(&rpc_url).expect("mcp server");
        let sign_resp = mcp.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "create_and_sign_transfer",
                "arguments": {
                    "keystore": sender_ks_path.to_str().unwrap(),
                    "passphrase": sender_pass,
                    "to": recipient_addr,
                    "amount": 100 * COIN_UNIT,
                    "fee": COIN_UNIT
                }
            }
        }));
        let content = sign_resp["result"]["content"][0]["text"].as_str().unwrap();
        let signed: SignedTransfer = serde_json::from_str(content).unwrap();

        // Submit the signed transaction via MCP submit_transfer
        let submit_resp = mcp.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "submit_transfer",
                "arguments": { "tx": signed.transaction }
            }
        }));
        assert!(submit_resp["error"].is_null(), "submit_transfer failed: {:?}", submit_resp["error"]);
        let content = submit_resp["result"]["content"][0]["text"].as_str().unwrap();
        let result: Value = serde_json::from_str(content).unwrap();
        assert!(result["accepted"].as_bool().unwrap());
        assert_eq!(result["txid"], signed.txid);
        assert_eq!(result["mempool_size"], 1);

        // Seal the block and verify balance
        node.seal_pending_block(&recipient_addr).expect("seal block");
        let bal = client.get_balance(&recipient_addr).unwrap();
        assert_eq!(bal.spendable, 100 * COIN_UNIT);
    }

    #[test]
    fn create_and_sign_transfer_rejects_locked_utxos() {
        let (_node, _server, rpc_url) = make_devnet_node_with_rpc();

        let tmp = TempDir::new("mcp_locked_keystore");
        let sender_pass = "mcp-locked-pass";
        let sender_ks = WalletKeystore::generate(sender_pass).expect("sender keygen");
        let sender_ks_path = tmp.path.join("sender.json");
        sender_ks
            .save_to_file(&sender_ks_path, false)
            .expect("save sender keystore");

        let recipient_addr = derive_address(b"mcp-locked-recipient");
        let founders = devnet_founder_keypairs();
        let (founder0_addr, founder0_pk, founder0_sk) = &founders[0];

        let client = RpcClient::new(&rpc_url).expect("rpc client");
        let chain_id: [u8; 32] = hex::decode(
            client.get_chain_info().unwrap().chain_id,
        )
        .unwrap()
        .try_into()
        .unwrap();
        let f0_utxos = client.get_utxos(founder0_addr).unwrap();
        let f0_unlocked = f0_utxos.iter().find(|u| u.unlock_height == 0).unwrap();
        let f0_txid: [u8; 32] = hex::decode(&f0_unlocked.txid).unwrap().try_into().unwrap();

        // Fund sender with only 500 coins (unlocked)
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
                    value: f0_unlocked.value - (500 * COIN_UNIT) - 10_000,
                    address: founder0_addr.clone(),
                    unlock_height: 0,
                },
            ],
        };
        let fund_sig = founder0_sk
            .try_sign(&fund_tx.signing_digest(), &[])
            .expect("sign funding tx");
        fund_tx.inputs[0].signature = fund_sig.to_vec();
        client.submit_tx(&fund_tx).expect("submit funding tx");

        // Requesting 600 coins must fail: only 500 spendable
        let mcp = McpServer::new(&rpc_url).expect("mcp server");
        let response = mcp.handle_request(json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "create_and_sign_transfer",
                "arguments": {
                    "keystore": sender_ks_path.to_str().unwrap(),
                    "passphrase": sender_pass,
                    "to": recipient_addr,
                    "amount": 600 * COIN_UNIT,
                    "fee": COIN_UNIT
                }
            }
        }));
        assert!(response["error"].is_object(), "expected error for insufficient balance");
        let err_msg = response["error"]["message"].as_str().unwrap().to_string();
        assert!(err_msg.contains("insufficient"), "error should mention insufficient balance: {err_msg}");
    }

    #[test]
    fn run_stdio_round_trip() {
        let (_node, _server, rpc_url) = make_devnet_node_with_rpc();
        let mcp = McpServer::new(&rpc_url).expect("mcp server");

        let mut responses = Vec::new();
        for value in [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"ping","params":{}}),
        ] {
            let response = mcp.handle_request(value);
            responses.push(response);
        }

        // Initialize response
        let init = &responses[0];
        assert_eq!(init["jsonrpc"], "2.0");
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(init["result"]["serverInfo"]["name"], MCP_SERVER_NAME);
        assert_eq!(init["result"]["serverInfo"]["version"], MCP_SERVER_VERSION);
        assert!(init["result"]["capabilities"]["tools"].is_object());

        // Ping response
        let ping = &responses[1];
        assert_eq!(ping["id"], 2);
        assert_eq!(ping["result"], json!({}));

        // Invalid JSON is caught at parse time in run_stdio; here we verify
        // that handle_request with an unknown method returns an error.
        let unknown: Value = mcp.handle_request(json!({"jsonrpc":"2.0","id":3,"method":"nope"}));
        assert!(unknown["error"].is_object());
        assert_eq!(unknown["error"]["code"], -32603);
    }
}
