#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use qtmc_node::is_valid_address;
use qtmc_node::node::{ChainNode, NetworkMode, NodeError};
use qtmc_node::p2p::{MiningHold, P2pServer, DEFAULT_P2P_BIND, PeerTarget};
use qtmc_node::rpc::{RpcError, RpcServer};

const DEFAULT_DATA_DIR: &str = "./data";
const DEFAULT_RPC_BIND: &str = "127.0.0.1:9332";
/// Upper bound for `--mine-threads` (a typo guard, not a tuning value).
const MAX_MINE_THREADS: usize = 1_024;
/// How often the miner logs its hashrate, after a first line at one tenth of this.
const HASHRATE_LOG_SECS: u64 = 60;
/// Mine anyway when a peer claims a longer chain but our tip has not moved for this long.
const CATCH_UP_STALL_SECS: u64 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliConfig {
    data_dir: PathBuf,
    rpc_bind: SocketAddr,
    p2p_bind: SocketAddr,
    bootstrap_genesis: bool,
    genesis_manifest: Option<PathBuf>,
    devnet: bool,
    mine_address: Option<String>,
    /// `--mine-threads`; `None` means [`default_mine_threads`].
    mine_threads: Option<usize>,
    peers: Vec<PeerTarget>,
    allow_deep_reorg: bool,
    no_discovery: bool,
    show_help: bool,
}

fn parse_args<I>(args: I) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = String>,
{
    let mut data_dir = PathBuf::from(DEFAULT_DATA_DIR);
    let mut rpc_bind: SocketAddr = DEFAULT_RPC_BIND
        .parse()
        .map_err(|e| format!("invalid default rpc-bind: {e}"))?;
    let mut p2p_bind: SocketAddr = DEFAULT_P2P_BIND
        .parse()
        .map_err(|e| format!("invalid default p2p-bind: {e}"))?;
    let mut bootstrap_genesis = false;
    let mut genesis_manifest: Option<PathBuf> = None;
    let mut devnet = false;
    let mut mine_address: Option<String> = None;
    let mut mine_threads: Option<usize> = None;
    let mut peers: Vec<PeerTarget> = Vec::new();
    let mut allow_deep_reorg = false;
    let mut no_discovery = false;
    let mut show_help = false;

    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--data-dir" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--data-dir requires a path argument".to_string())?;
                data_dir = PathBuf::from(val);
            }
            "--rpc-bind" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--rpc-bind requires a socket address".to_string())?;
                let parsed: SocketAddr = val
                    .parse()
                    .map_err(|e| format!("invalid --rpc-bind address '{val}': {e}"))?;
                if !parsed.ip().is_loopback() {
                    return Err(format!(
                        "refusing non-loopback --rpc-bind '{parsed}'; local RPC must bind strictly to 127.0.0.1 / loopback"
                    ));
                }
                rpc_bind = parsed;
            }
            "--p2p-bind" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--p2p-bind requires a socket address".to_string())?;
                p2p_bind = val
                    .parse()
                    .map_err(|e| format!("invalid --p2p-bind address '{val}': {e}"))?;
            }
            "--bootstrap-genesis" => {
                bootstrap_genesis = true;
            }
            "--genesis-manifest" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--genesis-manifest requires a file path".to_string())?;
                genesis_manifest = Some(PathBuf::from(val));
            }
            "--devnet" => {
                devnet = true;
            }
            "--mine" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--mine requires a qtmc1... coinbase address".to_string())?;
                if !is_valid_address(&val) {
                    return Err(format!("invalid --mine address '{val}'"));
                }
                mine_address = Some(val);
            }
            "--mine-threads" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--mine-threads requires a number".to_string())?;
                let threads = val
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=MAX_MINE_THREADS).contains(n))
                    .ok_or_else(|| {
                        format!(
                            "invalid --mine-threads '{val}': expected a whole number from 1 to {MAX_MINE_THREADS}"
                        )
                    })?;
                mine_threads = Some(threads);
            }
            "--peer" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--peer requires a host:port argument".to_string())?;
                // Shape-only validation at parse time: no DNS lookup is performed so a
                // transient DNS outage cannot prevent the node from starting. Accepts
                // `IP:port` (IPv4 or `[IPv6]:port`) or `hostname:port`. The host must be
                // non-empty and the port present, a valid u16, and non-zero.
                let target = match val.parse::<SocketAddr>() {
                    Ok(addr) => PeerTarget::Addr(addr),
                    Err(_) => {
                        let (host, port_str) = val
                            .rsplit_once(':')
                            .ok_or_else(|| format!("invalid --peer address '{val}': expected host:port"))?;
                        if host.is_empty() {
                            return Err(format!(
                                "invalid --peer address '{val}': empty host"
                            ));
                        }
                        let port: u16 = port_str.parse().map_err(|_| {
                            format!("invalid --peer address '{val}': port must be a number")
                        })?;
                        if port == 0 {
                            return Err(format!(
                                "invalid --peer address '{val}': port must be non-zero"
                            ));
                        }
                        PeerTarget::Host {
                            host: host.to_string(),
                            port,
                        }
                    }
                };
                peers.push(target);
            }
            "--allow-deep-reorg" => {
                allow_deep_reorg = true;
            }
            "--no-discovery" => {
                no_discovery = true;
            }
            "--help" | "-h" => {
                show_help = true;
            }
            unknown => {
                return Err(format!("unknown argument: {unknown}"));
            }
        }
    }

    if !show_help && devnet && genesis_manifest.is_some() {
        return Err(NodeError::DevnetManifestConflict.to_string());
    }
    if !show_help && mine_threads.is_some() && mine_address.is_none() {
        return Err("--mine-threads needs --mine <ADDRESS>".to_string());
    }

    Ok(CliConfig {
        data_dir,
        rpc_bind,
        p2p_bind,
        bootstrap_genesis,
        genesis_manifest,
        devnet,
        mine_address,
        mine_threads,
        peers,
        allow_deep_reorg,
        no_discovery,
        show_help,
    })
}

fn print_usage() {
    println!(
        "\
qtmc-node — Quantum Cash (ML-DSA-65) Layer-1 Node

USAGE:
    qtmc-node [OPTIONS]

OPTIONS:
    --data-dir <PATH>              Persistent redb chain directory (default: ./data)
    --rpc-bind <ADDR>              Loopback JSON-RPC bind address (default: 127.0.0.1:9332)
    --bootstrap-genesis            Initialize Block 0 if chain storage is empty (mainnet uses the
                                   embedded genesis; --genesis-manifest is an optional override)
    --genesis-manifest <PATH>      Optional override of the embedded mainnet genesis; on mainnet
                                   must produce the same Block 0 hash or the node refuses to start
    --devnet                       Use 10 deterministic test founder addresses (devnet only)
    --mine <ADDRESS>               Mine blocks in the background (SHA3-256 PoW); rewards go to ADDRESS
    --mine-threads <N>             CPU threads used by --mine (default: all but one, at least 1)
    --peer <host:port>             Outbound peer (IP or DNS name), repeatable
    --no-discovery                 Private node: connect only to --peer nodes, and never let this
                                   node's address be passed on to others. Same as setting the
                                   environment variable QTMC_DISCOVERY=off
    --allow-deep-reorg             Recovery only, for ONE run: ignore finality (max reorg depth
                                   100 blocks) so a node that was cut off from the network can
                                   switch back to the heavier public chain. Never leave it on.
    -h, --help                     Print help information"
    );
}

/// Discovery is on unless `--no-discovery` or `QTMC_DISCOVERY` says otherwise. A value we
/// don't recognise counts as off: a typo must not expose a node meant to be private.
fn discovery_enabled(no_discovery: bool, env: Option<&str>) -> bool {
    let env_on = match env.map(|v| v.trim().to_ascii_lowercase()) {
        None => true,
        Some(v) => matches!(v.as_str(), "" | "on" | "1" | "true" | "yes"),
    };
    !no_discovery && env_on
}

/// Threads used when `--mine-threads` is not given: every CPU available to the process (CPU
/// affinity and container CPU limits count) except one, left free for syncing and other programs.
fn default_mine_threads() -> usize {
    let cpus = thread::available_parallelism().map_or(1, |n| n.get());
    cpus.saturating_sub(1).clamp(1, MAX_MINE_THREADS)
}

/// Wait until [`P2pServer::mining_hold`] allows mining. Returns `false` if `stop` was raised.
fn wait_until_ready_to_mine(node: &ChainNode, p2p: &P2pServer, stop: &AtomicBool) -> bool {
    let mut announced: Option<std::mem::Discriminant<MiningHold>> = None;
    let mut last_tip = None;
    let mut last_progress = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let hold = match p2p.mining_hold() {
            Ok(Some(hold)) => hold,
            Ok(None) => {
                if announced.is_some() {
                    eprintln!("miner: caught up with the network, starting to mine");
                }
                return true;
            }
            Err(err) => {
                eprintln!("miner: {err}; retrying in 2s");
                thread::sleep(Duration::from_secs(2));
                continue;
            }
        };
        let tip = node.storage().tip().ok().flatten().map(|t| t.hash);
        // Waiting for a peer is not a stalled sync: the clock starts once one is connected.
        if tip != last_tip || hold == MiningHold::NoPeer {
            last_tip = tip;
            last_progress = Instant::now();
        } else if last_progress.elapsed() >= Duration::from_secs(CATCH_UP_STALL_SECS) {
            eprintln!(
                "miner: a peer reports a longer chain but no block arrived for {CATCH_UP_STALL_SECS}s; mining on our tip"
            );
            return true;
        }
        let kind = std::mem::discriminant(&hold);
        if announced != Some(kind) {
            announced = Some(kind);
            match hold {
                MiningHold::NoPeer => eprintln!("miner: waiting for a --peer connection before mining"),
                MiningHold::CatchingUp { our_height, peer_height } => eprintln!(
                    "miner: waiting for the chain to sync before mining (height {our_height} of {peer_height})"
                ),
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
    false
}

/// Log the hashrate of `hashes` (total hashes tried) while the miner runs.
fn spawn_hashrate_log(hashes: Arc<AtomicU64>, threads: usize, stop: Arc<AtomicBool>) {
    thread::spawn(move || {
        let mut wait = Duration::from_secs(HASHRATE_LOG_SECS / 10);
        while !stop.load(Ordering::Relaxed) {
            let before = hashes.load(Ordering::Relaxed);
            if before == 0 {
                // Still waiting for the sync: start measuring with the first hash.
                thread::sleep(Duration::from_millis(500));
                continue;
            }
            let start = Instant::now();
            thread::sleep(wait);
            let tried = hashes.load(Ordering::Relaxed).wrapping_sub(before);
            if tried > 0 {
                let mhs = tried as f64 / start.elapsed().as_secs_f64() / 1e6;
                eprintln!("miner: {mhs:.2} MH/s on {threads} thread(s)");
                wait = Duration::from_secs(HASHRATE_LOG_SECS);
            }
        }
    });
}

/// Background block production: mine on top of the tip, forever, until `stop` is raised.
/// Each newly mined block (already applied locally) is announced to connected P2P peers
/// via `P2pServer::announce_mined_block()` without re-applying it locally.
fn spawn_miner(
    node: Arc<ChainNode>,
    p2p_server: Arc<P2pServer>,
    address: String,
    threads: usize,
    stop: Arc<AtomicBool>,
) {
    let hashes = Arc::new(AtomicU64::new(0));
    spawn_hashrate_log(Arc::clone(&hashes), threads, Arc::clone(&stop));
    thread::spawn(move || {
        while wait_until_ready_to_mine(&node, &p2p_server, &stop) {
            match node.mine_next_block_with(&address, &stop, threads, &hashes) {
                Ok(Some(block)) => {
                    if let Err(e) = p2p_server.announce_mined_block(&block) {
                        eprintln!(
                            "miner: failed to announce block height={} hash={} to peers: {e}",
                            block.header.height, block.hash
                        );
                    } else {
                        eprintln!(
                            "mined block height={} hash={} txs={} (announced to peers)",
                            block.header.height, block.hash, block.tx_count
                        );
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    eprintln!("miner: {err}; retrying in 2s");
                    thread::sleep(Duration::from_secs(2));
                }
            }
        }
    });
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = parse_args(std::env::args().skip(1))?;
    if config.show_help {
        print_usage();
        return Ok(());
    }

    let network = if config.devnet {
        NetworkMode::Devnet
    } else {
        NetworkMode::Mainnet
    };

    // Wire the P2P relay channel before the node exists: locally submitted txs
    // (via RPC/wallet) are gossiped to peers. mpsc ensures a slow relay never
    // blocks submission. No circular Arc: ChainNode holds only a Sender; P2pServer
    // holds Arc<ChainNode> but not the Sender.
    let (relay_tx, relay_rx) = mpsc::channel();
    let node = Arc::new(ChainNode::open_with_options(&config.data_dir, network, config.allow_deep_reorg)?.with_relay_tx(relay_tx));

    // On mainnet, refuse to start if an existing data dir's Block 0 differs from
    // MAINNET_GENESIS_HASH.
    node.verify_stored_genesis()?;

    // Bootstrap Block 0 if the chain is empty. On mainnet the embedded genesis is used
    // automatically (no --bootstrap-genesis required); devnet still requires the flag.
    let should_bootstrap = config.bootstrap_genesis
        || (network == NetworkMode::Mainnet && node.storage().tip()?.is_none());
    if should_bootstrap {
        let created = node.bootstrap_genesis(config.genesis_manifest.as_deref())?;
        if created {
            let info = node.get_chain_info()?;
            eprintln!(
                "Bootstrapped {} genesis block (height={:?}, hash={:?})",
                info.network, info.tip_height, info.tip_hash
            );
        } else {
            let info = node.get_chain_info()?;
            eprintln!(
                "Chain already initialized on {} (tip_height={:?})",
                info.network, info.tip_height
            );
        }
    }

    let server = RpcServer::start(config.rpc_bind, Arc::clone(&node)).map_err(|e| match e {
        RpcError::NonLoopbackBind(addr) => {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("non-loopback {addr}"))
                .into()
        }
        other => Box::new(other) as Box<dyn std::error::Error>,
    })?;

    eprintln!(
        "qtmc-node ({}) JSON-RPC listening on http://{}",
        network.as_str(),
        server.local_addr()
    );

    // P2P networking on port 9333 (reachable by other nodes, unlike loopback-only RPC).
    let mut p2p_server =
        P2pServer::start(config.p2p_bind, Arc::clone(&node), config.peers.clone())?;
    let env = std::env::var_os("QTMC_DISCOVERY");
    if discovery_enabled(config.no_discovery, env.as_deref().map(|v| v.to_string_lossy()).as_deref()) {
        p2p_server = p2p_server.with_discovery(Some(config.data_dir.join("peers.json")));
    } else {
        eprintln!("p2p: discovery is off (only --peer connections)");
    }
    let p2p_server = Arc::new(p2p_server);
    let p2p_addr = p2p_server.local_addr()?;

    // Connect to configured bootstrap/seed peers on startup.
    let _ = P2pServer::connect_configured_peers(Arc::clone(&p2p_server));

    // Background reconnect loop for outbound/seed peers (retries every 5s).
    let reconnect_handle = P2pServer::reconnect_loop(Arc::clone(&p2p_server), 5);

    let discovery_handle = P2pServer::discovery_loop(Arc::clone(&p2p_server));

    let p2p_handle = {
        let server = Arc::clone(&p2p_server);
        thread::spawn(move || {
            let _ = P2pServer::accept_loop(server);
        })
    };
    eprintln!("qtmc-node ({}) P2P listening on {}", network.as_str(), p2p_addr);

    // Relay receiver: drain the channel and gossip each locally accepted tx to peers.
    let relay_server = Arc::clone(&p2p_server);
    thread::spawn(move || {
        for tx in relay_rx {
            if let Err(e) = relay_server.gossip_tx(&tx) {
                eprintln!("p2p: relay gossip failed for {}: {}", hex::encode(tx.txid()), e);
            }
        }
    });

    let stop = Arc::new(AtomicBool::new(false));
    if let Some(address) = config.mine_address.clone() {
        let threads = config.mine_threads.unwrap_or_else(default_mine_threads);
        eprintln!("background miner enabled on {threads} CPU thread(s); coinbase rewards -> {address}");
        spawn_miner(
            Arc::clone(&node),
            Arc::clone(&p2p_server),
            address,
            threads,
            Arc::clone(&stop),
        );
    }
    server.wait();
    p2p_server.stop();
    let _ = p2p_handle.join();
    let _ = reconnect_handle.join();
    let _ = discovery_handle.join();
    stop.store(true, Ordering::Relaxed);
    Ok(())
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn defaults_match_spec() {
        let cfg = parse_args(to_args(&[])).expect("default args valid");
        assert_eq!(cfg.data_dir, PathBuf::from("./data"));
        assert_eq!(cfg.rpc_bind, "127.0.0.1:9332".parse().unwrap());
        assert_eq!(cfg.p2p_bind, "0.0.0.0:9333".parse().unwrap());
        assert!(!cfg.bootstrap_genesis);
        assert_eq!(cfg.genesis_manifest, None);
        assert!(!cfg.devnet);
        assert_eq!(cfg.mine_address, None);
        assert!(cfg.peers.is_empty());
    }

    #[test]
    fn peer_flag_parses() {
        let cfg = parse_args(to_args(&[
            "--peer",
            "127.0.0.1:19333",
            "--peer",
            "10.0.0.5:9333",
        ]))
        .expect("valid --peer args");
        assert_eq!(
            cfg.peers,
            vec![
                PeerTarget::Addr("127.0.0.1:19333".parse().unwrap()),
                PeerTarget::Addr("10.0.0.5:9333".parse().unwrap()),
            ]
        );

        // DNS names and bracketed IPv6 are accepted at parse time (no lookup).
        for valid in [
            "127.0.0.1:19333",
            "[::1]:19333",
            "localhost:19333",
            "seed.example.org:9333",
        ] {
            let cfg = parse_args(to_args(&["--peer", valid])).expect("{valid} should parse");
            assert_eq!(cfg.peers[0].to_string(), valid, "{valid} round-trips through Display");
        }

        // Malformed / missing-port / zero / out-of-range ports are rejected.
        for invalid in [
            "notanaddress", // no port at all
            "host:",        // empty port
            ":9333",        // empty host
            "host:0",       // zero port
            "host:70000",   // out of u16 range
        ] {
            assert!(
                parse_args(to_args(&["--peer", invalid])).is_err(),
                "{invalid} should be rejected"
            );
        }

        // Missing argument is rejected.
        assert!(parse_args(to_args(&["--peer"])).is_err());
    }

    #[test]
    fn discovery_can_be_switched_off() {
        assert!(!parse_args(vec![]).unwrap().no_discovery);
        assert!(parse_args(to_args(&["--no-discovery"])).unwrap().no_discovery);
        for on in [None, Some(""), Some("on"), Some("1"), Some("TRUE")] {
            assert!(discovery_enabled(false, on), "{on:?}");
            assert!(!discovery_enabled(true, on), "{on:?}");
        }
        for off in ["off", "OFF", "0", "false", "no", "offf"] {
            assert!(!discovery_enabled(false, Some(off)), "{off:?}");
        }
    }

    #[test]
    fn mine_flag_requires_valid_address() {
        let addr = qtmc_node::derive_address(b"miner-pk");
        let cfg = parse_args(to_args(&["--devnet", "--mine", &addr])).expect("valid --mine");
        assert_eq!(cfg.mine_address, Some(addr));
        assert!(parse_args(to_args(&["--mine", "notanaddress"])).is_err());
        assert!(parse_args(to_args(&["--mine"])).is_err());
    }

    #[test]
    fn mine_threads_flag_is_validated() {
        let addr = qtmc_node::derive_address(b"miner-pk");
        let parse = |extra: &[&str]| {
            let mut args = to_args(&["--mine", &addr]);
            args.extend(to_args(extra));
            parse_args(args)
        };
        assert_eq!(parse(&[]).unwrap().mine_threads, None);
        assert_eq!(parse(&["--mine-threads", "1"]).unwrap().mine_threads, Some(1));
        assert_eq!(parse(&["--mine-threads", "1024"]).unwrap().mine_threads, Some(1024));
        for bad in ["0", "1025", "-1", "2.5", "all", ""] {
            assert!(parse(&["--mine-threads", bad]).is_err(), "{bad:?} should be rejected");
        }
        assert!(parse(&["--mine-threads"]).is_err());
        // Without --mine the flag would silently do nothing.
        let err = parse_args(to_args(&["--mine-threads", "4"])).unwrap_err();
        assert!(err.contains("--mine"), "{err}");
    }

    #[test]
    fn default_mine_threads_leaves_one_cpu_free() {
        let cpus = thread::available_parallelism().map_or(1, |n| n.get());
        let threads = default_mine_threads();
        assert!(threads >= 1);
        assert_eq!(threads, (cpus - 1).clamp(1, MAX_MINE_THREADS));
    }

    #[test]
    fn devnet_bootstrap_parses_cleanly() {
        let cfg = parse_args(to_args(&[
            "--data-dir",
            "/tmp/qtmc-dev",
            "--rpc-bind",
            "127.0.0.1:19332",
            "--bootstrap-genesis",
            "--devnet",
        ]))
        .expect("devnet args valid");

        assert_eq!(cfg.data_dir, PathBuf::from("/tmp/qtmc-dev"));
        assert_eq!(cfg.rpc_bind, "127.0.0.1:19332".parse().unwrap());
        assert!(cfg.bootstrap_genesis);
        assert!(cfg.devnet);
    }

    #[test]
    fn p2p_bind_parses() {
        let cfg = parse_args(to_args(&["--p2p-bind", "127.0.0.1:19333"])).expect("valid p2p-bind");
        assert_eq!(cfg.p2p_bind, "127.0.0.1:19333".parse().unwrap());
    }

    #[test]
    fn rejects_non_loopback_rpc_bind() {
        let err = parse_args(to_args(&["--rpc-bind", "0.0.0.0:9332"])).unwrap_err();
        assert!(err.contains("loopback"));
    }

    #[test]
    fn mainnet_bootstrap_without_manifest_is_accepted() {
        // --bootstrap-genesis no longer requires --genesis-manifest on mainnet;
        // the embedded genesis is used automatically.
        let cfg = parse_args(to_args(&["--bootstrap-genesis"])).expect("mainnet bootstrap without manifest parses");
        assert!(cfg.bootstrap_genesis);
        assert_eq!(cfg.genesis_manifest, None);
        assert!(!cfg.devnet);
    }

    #[test]
    fn rejects_devnet_combined_with_manifest() {
        let err = parse_args(to_args(&[
            "--devnet",
            "--bootstrap-genesis",
            "--genesis-manifest",
            "custom_genesis.json",
        ]))
        .unwrap_err();
        assert!(err.contains("--devnet"));
    }
}
