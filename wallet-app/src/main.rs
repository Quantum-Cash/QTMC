#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

use qtmc_node::node::NetworkMode;
use qtmc_wallet_app::settings::{default_data_dir, parse_peer};
use qtmc_wallet_app::ui::{App, Launch};

const HELP: &str = "\
qtmc-wallet-app — Quantum Cash (QTMC) desktop wallet

OPTIONS:
    --data-dir <PATH>    Keep the chain and settings in this folder
    --peer <host:port>   Connect to this node instead of the saved ones (repeatable)
    --devnet             Use the local test network (needs --peer and --data-dir)
    -h, --help           Print this help
    -V, --version        Print the version";

fn parse_args(args: impl Iterator<Item = String>) -> Result<Option<Launch>, String> {
    let mut data_dir = None;
    let mut peers = Vec::new();
    let mut network = NetworkMode::Mainnet;
    let mut args = args;
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--data-dir" => data_dir = Some(PathBuf::from(value()?)),
            "--peer" => {
                let peer = value()?;
                parse_peer(&peer)?;
                peers.push(peer);
            }
            "--devnet" => network = NetworkMode::Devnet,
            "-h" | "--help" => {
                println!("{HELP}");
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("qtmc-wallet-app {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    if network == NetworkMode::Devnet && (peers.is_empty() || data_dir.is_none()) {
        return Err("--devnet needs --peer and --data-dir".into());
    }
    let data_dir = data_dir.or_else(default_data_dir).ok_or("no home folder found; use --data-dir")?;
    Ok(Some(Launch { data_dir, network, peers }))
}

fn main() -> std::process::ExitCode {
    let launch = match parse_args(std::env::args().skip(1)) {
        Ok(Some(launch)) => launch,
        Ok(None) => return std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let icon = if cfg!(target_os = "macos") {
        // An empty icon keeps the one of the app package.
        eframe::egui::IconData::default()
    } else {
        eframe::icon_data::from_png_bytes(include_bytes!("../assets/logo.png")).unwrap_or_default()
    };
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("QTMC Wallet")
            .with_app_id("qtmc-wallet")
            .with_icon(icon)
            .with_inner_size([1040.0, 700.0])
            .with_min_inner_size([820.0, 560.0]),
        centered: true,
        ..Default::default()
    };
    match eframe::run_native("QTMC Wallet", options, Box::new(|cc| Ok(Box::new(App::new(cc, launch))))) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            // There is no window to show this in.
            rfd::MessageDialog::new()
                .set_level(rfd::MessageLevel::Error)
                .set_title("QTMC Wallet")
                .set_description(format!("The window could not be opened: {e}"))
                .show();
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Option<Launch>, String> {
        parse_args(args.iter().map(ToString::to_string))
    }

    #[test]
    fn options_are_checked() {
        let l = parse(&["--data-dir", "/x", "--peer", "a.example:9333"]).unwrap().unwrap();
        assert_eq!((l.data_dir, l.peers.len()), (PathBuf::from("/x"), 1));
        assert!(parse(&["--devnet"]).is_err());
        assert!(parse(&["--peer", "nope"]).is_err());
        assert!(parse(&["--data-dir"]).is_err());
        assert!(parse(&["--mine"]).is_err());
    }
}
