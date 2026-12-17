#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::node::{ChainNode, NodeError};
use crate::Transaction;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Error)]
pub enum RpcError {
    #[error("security boundary violation: RPC must bind to a loopback address (got {0})")]
    NonLoopbackBind(SocketAddr),
    #[error("I/O error binding RPC server: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JsonRpcErrorObject {
    pub code: i64,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcErrorObject>,
}

impl JsonRpcResponse {
    fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcErrorObject {
                code,
                message: message.into(),
            }),
        }
    }
}

#[derive(Debug, Deserialize)]
struct HeightParam {
    height: u64,
}

#[derive(Debug, Deserialize)]
struct HashParam {
    hash: String,
}

#[derive(Debug, Deserialize)]
struct AddressParam {
    address: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SubmitTxParam {
    WrappedTx { tx: Transaction },
    WrappedTransaction { transaction: Transaction },
    Positional([Transaction; 1]),
    Direct(Transaction),
}

impl SubmitTxParam {
    fn into_tx(self) -> Transaction {
        match self {
            Self::WrappedTx { tx } | Self::WrappedTransaction { transaction: tx } => tx,
            Self::Positional([tx]) | Self::Direct(tx) => tx,
        }
    }
}

/// Loopback-only HTTP/1.1 JSON-RPC 2.0 server backed by `ChainNode`.
pub struct RpcServer {
    local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl RpcServer {
    /// Start listening on `bind_addr` (must be a loopback IP such as `127.0.0.1:9332`).
    pub fn start(bind_addr: SocketAddr, node: Arc<ChainNode>) -> Result<Self, RpcError> {
        if !bind_addr.ip().is_loopback() {
            return Err(RpcError::NonLoopbackBind(bind_addr));
        }

        let listener = TcpListener::bind(bind_addr)?;
        let local_addr = listener.local_addr()?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_flag = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                let Ok(stream) = incoming else {
                    continue;
                };
                if shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                let node_ref = Arc::clone(&node);
                thread::spawn(move || {
                    let _ = handle_connection(stream, &node_ref);
                });
            }
        });

        Ok(Self {
            local_addr,
            shutdown,
            accept_thread: Some(handle),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Block the current thread until the accept loop terminates.
    pub fn wait(mut self) {
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }

    /// Signal the server to stop accepting connections and wait for its thread to finish.
    pub fn shutdown(mut self) {
        self.stop_internal();
    }

    fn stop_internal(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RpcServer {
    fn drop(&mut self) {
        self.stop_internal();
    }
}

fn handle_connection(stream: TcpStream, node: &ChainNode) -> std::io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Ok(());
    }
    if request_line.len() > MAX_HEADER_BYTES {
        return write_http_response(stream, 413, "Payload Too Large", br#"{"error":"header too large"}"#);
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut content_length: usize = 0;
    let mut total_header_bytes = request_line.len();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        total_header_bytes += read;
        if total_header_bytes > MAX_HEADER_BYTES {
            return write_http_response(
                stream,
                413,
                "Payload Too Large",
                br#"{"error":"headers too large"}"#,
            );
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val.trim().parse::<usize>() {
                    content_length = len;
                } else {
                    return write_http_response(
                        stream,
                        400,
                        "Bad Request",
                        br#"{"error":"invalid content-length"}"#,
                    );
                }
            }
        }
    }

    if method == "GET" && path == "/health" {
        return write_http_response(stream, 200, "OK", br#"{"status":"ok"}"#);
    }

    if method != "POST" {
        return write_http_response(
            stream,
            405,
            "Method Not Allowed",
            br#"{"error":"only POST / and GET /health are supported"}"#,
        );
    }

    if path != "/" {
        return write_http_response(stream, 404, "Not Found", br#"{"error":"not found"}"#);
    }

    if content_length > MAX_BODY_BYTES {
        return write_http_response(
            stream,
            413,
            "Payload Too Large",
            br#"{"error":"request body exceeds 1 MiB limit"}"#,
        );
    }

    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body)?;

    let response = match serde_json::from_slice::<JsonRpcRequest>(&body) {
        Ok(req) => dispatch_rpc(req, node),
        Err(err) => JsonRpcResponse::err(Value::Null, -32700, format!("parse error: {err}")),
    };

    let payload = serde_json::to_vec(&response)
        .unwrap_or_else(|_| br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal serialization error"}}"#.to_vec());
    write_http_response(stream, 200, "OK", &payload)
}

fn write_http_response(
    mut stream: TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

pub fn dispatch_rpc(req: JsonRpcRequest, node: &ChainNode) -> JsonRpcResponse {
    if let Some(ref version) = req.jsonrpc {
        if version != "2.0" {
            return JsonRpcResponse::err(req.id, -32600, "invalid jsonrpc version; expected 2.0");
        }
    }

    let id = req.id.clone();
    match dispatch_method(&req.method, req.params, node) {
        Ok(result) => JsonRpcResponse::ok(id, result),
        Err((code, msg)) => JsonRpcResponse::err(id, code, msg),
    }
}

fn dispatch_method(
    method: &str,
    params: Value,
    node: &ChainNode,
) -> Result<Value, (i64, String)> {
    match method {
        "get_supply_stats" => {
            let stats = node.get_supply_stats().map_err(map_node_err)?;
            to_value(stats)
        }
        "get_miner_stats" => {
            let blocks = parse_blocks_param(params)?;
            let stats = node.get_miner_stats(blocks).map_err(map_node_err)?;
            to_value(stats)
        }
        "get_network_health" => {
            let health = node.get_network_health().map_err(map_node_err)?;
            to_value(health)
        }
        "get_chain_info" => {
            let info = node.get_chain_info().map_err(map_node_err)?;
            to_value(info)
        }
        "get_block_by_height" => {
            let height = parse_height_param(params)?;
            let block = node.get_block_by_height(height).map_err(map_node_err)?;
            to_value(block)
        }
        "get_block_by_hash" => {
            let hash = parse_hash_param(params)?;
            let block = node.get_block_by_hash(&hash).map_err(map_node_err)?;
            to_value(block)
        }
        "get_balance" => {
            let address = parse_address_param(params)?;
            let balance = node.get_balance(&address).map_err(map_node_err)?;
            to_value(balance)
        }
        "get_utxos" => {
            let address = parse_address_param(params)?;
            let utxos = node.get_utxos(&address).map_err(map_node_err)?;
            to_value(utxos)
        }
        "get_vesting_schedule" => {
            let address = parse_address_param(params)?;
            let schedule = node.get_vesting_schedule(&address).map_err(map_node_err)?;
            to_value(schedule)
        }
        "validate_pqc_address" => {
            let address = parse_address_param(params)?;
            to_value(node.validate_pqc_address(&address))
        }
        "submit_tx" => {
            let tx: SubmitTxParam = serde_json::from_value(params)
                .map_err(|e| (-32602, format!("invalid transaction params: {e}")))?;
            let resp = node.submit_tx(tx.into_tx()).map_err(map_node_err)?;
            to_value(resp)
        }
        _ => Err((-32601, format!("method '{method}' not found"))),
    }
}

fn parse_height_param(params: Value) -> Result<u64, (i64, String)> {
    if let Ok(HeightParam { height }) = serde_json::from_value::<HeightParam>(params.clone()) {
        return Ok(height);
    }
    if let Ok([height]) = serde_json::from_value::<[u64; 1]>(params) {
        return Ok(height);
    }
    Err((-32602, "expected {\"height\": <u64>} or [<u64>]".to_string()))
}

fn parse_hash_param(params: Value) -> Result<String, (i64, String)> {
    if let Ok(HashParam { hash }) = serde_json::from_value::<HashParam>(params.clone()) {
        return Ok(hash);
    }
    if let Ok([hash]) = serde_json::from_value::<[String; 1]>(params) {
        return Ok(hash);
    }
    Err((-32602, "expected {\"hash\": \"<hex>\"} or [\"<hex>\"]".to_string()))
}

fn parse_address_param(params: Value) -> Result<String, (i64, String)> {
    if let Ok(AddressParam { address }) = serde_json::from_value::<AddressParam>(params.clone()) {
        return Ok(address);
    }
    if let Ok([address]) = serde_json::from_value::<[String; 1]>(params) {
        return Ok(address);
    }
    Err((
        -32602,
        "expected {\"address\": \"qtmc1...\"} or [\"qtmc1...\"]".to_string(),
    ))
}

/// Parse the `blocks` param for `get_miner_stats`.
///
/// Accepts `{"blocks": N}` or `[N]`. Missing/null params use the default of 1000.
/// The value is clamped to `1..=2000`.
fn parse_blocks_param(params: Value) -> Result<u64, (i64, String)> {
    let raw: Option<u64> = if let Ok(MinerStatsParam { blocks }) =
        serde_json::from_value::<MinerStatsParam>(params.clone())
    {
        blocks
    } else if let Ok([n]) = serde_json::from_value::<[u64; 1]>(params.clone()) {
        Some(n)
    } else if params.is_null() {
        None
    } else {
        return Err((-32602, "expected {\"blocks\": <u64>} or [<u64>]".to_string()));
    };
    Ok(raw.unwrap_or(1000).clamp(1, 2000))
}

#[derive(Debug, Deserialize)]
struct MinerStatsParam {
    blocks: Option<u64>,
}

fn to_value<T: Serialize>(value: T) -> Result<Value, (i64, String)> {
    serde_json::to_value(value)
        .map_err(|e| (-32603, format!("response serialization failed: {e}")))
}

fn map_node_err(err: NodeError) -> (i64, String) {
    let code = match &err {
        NodeError::InvalidAddress | NodeError::InvalidHex { .. } => -32602,
        NodeError::Consensus(_)
        | NodeError::MissingUtxo(_)
        | NodeError::MempoolConflict(_)
        | NodeError::DuplicateTransaction => -32001,
        NodeError::ChainNotInitialized => -32002,
        NodeError::FeeBelowMinimum { .. } => -32003,
        _ => -32603,
    };
    (code, err.to_string())
}
