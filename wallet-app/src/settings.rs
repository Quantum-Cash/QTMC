//! Where the wallet keeps its files, and the few choices it remembers.

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use qtmc_node::p2p::PeerTarget;
use serde::{Deserialize, Serialize};

pub const DEFAULT_PEER: &str = "seed1.qtmc.fyi:9333";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Wallet file opened last time.
    pub wallet_file: Option<PathBuf>,
    /// Nodes to connect to, `host:port`.
    pub peers: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self { wallet_file: None, peers: vec![DEFAULT_PEER.to_string()] }
    }
}

impl Settings {
    pub fn load(data_dir: &Path) -> Self {
        std::fs::read(data_dir.join("settings.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        write_file(&data_dir.join("settings.json"), &serde_json::to_vec_pretty(self)?)
    }

    pub fn peer_targets(&self) -> Vec<PeerTarget> {
        self.peers.iter().filter_map(|p| parse_peer(p).ok()).collect()
    }
}

pub fn parse_peer(text: &str) -> Result<PeerTarget, &'static str> {
    const HELP: &str = "Enter a node as name:port, for example seed1.qtmc.fyi:9333";
    let text = text.trim();
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return if addr.port() == 0 { Err(HELP) } else { Ok(PeerTarget::Addr(addr)) };
    }
    let (host, port) = text.rsplit_once(':').ok_or(HELP)?;
    let port: u16 = port.parse().map_err(|_| HELP)?;
    let host_ok = !host.is_empty()
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if port == 0 || !host_ok {
        return Err(HELP);
    }
    Ok(PeerTarget::Host { host: host.to_string(), port })
}

/// Per-user folder for the chain, the index and wallet files created here.
pub fn default_data_dir() -> Option<PathBuf> {
    let var = |name| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        return var("LOCALAPPDATA").map(|d| d.join("QTMC Wallet"));
    }
    if cfg!(target_os = "macos") {
        return var("HOME").map(|h| h.join("Library/Application Support/QTMC Wallet"));
    }
    var("XDG_DATA_HOME")
        .filter(|d| d.is_absolute())
        .or_else(|| var("HOME").map(|h| h.join(".local/share")))
        .map(|d| d.join("qtmc-wallet"))
}

/// Replace `path` in one step, so a crash or a full disk never leaves half a file.
pub fn write_file(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    let temp = PathBuf::from(temp);
    let mut file = std::fs::File::create(&temp)?;
    file.write_all(body)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&temp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_are_checked() {
        for good in [DEFAULT_PEER, "203.0.113.10:9333", "[2001:db8::1]:9333", " localhost:1 "] {
            assert!(parse_peer(good).is_ok(), "{good}");
        }
        for bad in ["", "seed1.qtmc.fyi", ":9333", "host:0", "host:99999", "http://x:80", "a b:80", "1.2.3.4:0"] {
            assert!(parse_peer(bad).is_err(), "{bad}");
        }
    }
}
