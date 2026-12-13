#![forbid(unsafe_code)]

//! Local stdio MCP wallet client binary.
//!
//! Speaks JSON-RPC 2.0 / MCP over line-delimited stdio. All `ML-DSA-65`
//! transaction signing happens locally via `src/wallet.rs`; only read-only
//! chain queries and signed-transaction broadcasts go over HTTP to the
//! loopback node RPC.

use std::process::ExitCode;

use qtmc_node::mcp_wallet::McpServer;

const DEFAULT_RPC_URL: &str = "http://127.0.0.1:9332";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let mut rpc_url = DEFAULT_RPC_URL.to_string();

    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--rpc-url" => {
                match iter.next() {
                    Some(url) => rpc_url = url.clone(),
                    None => {
                        eprintln!("error: --rpc-url requires a URL argument");
                        return ExitCode::from(2);
                    }
                }
            }
            "--help" | "-h" => {
                print_usage();
                return ExitCode::from(0);
            }
            _ => {
                eprintln!("error: unknown argument: {arg}");
                return ExitCode::from(2);
            }
        }
    }

    let server = match McpServer::new(&rpc_url) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to initialize MCP wallet client: {e}");
            return ExitCode::from(1);
        }
    };

    if let Err(e) = server.run_stdio(std::io::stdin().lock(), std::io::stdout().lock()) {
        eprintln!("error: MCP wallet client: {e}");
        return ExitCode::from(1);
    }

    ExitCode::from(0)
}

fn print_usage() {
    println!(
        "\
qtmc-mcp-wallet — Quantum Cash Local MCP Wallet Client

USAGE:
    qtmc-mcp-wallet [OPTIONS]

OPTIONS:
    --rpc-url <URL>       Node JSON-RPC URL (default: http://127.0.0.1:9332)
    -h, --help            Print help information

This client speaks JSON-RPC 2.0 / MCP over line-delimited stdio. All
ML-DSA-65 transaction signing is performed locally on this device; only
read-only chain queries and signed-transaction broadcasts go over HTTP to
the loopback node RPC. Remote MCP gateways are strictly read-only.
"
    );
}
