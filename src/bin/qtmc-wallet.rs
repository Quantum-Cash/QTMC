#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use qtmc_node::wallet::{send_from_keystore, RpcClient, WalletKeystore};
use zeroize::Zeroizing;

const DEFAULT_RPC_URL: &str = "http://127.0.0.1:9332";

#[derive(Debug, Clone, PartialEq, Eq)]
enum WalletCommand {
    Keygen {
        out: PathBuf,
        passphrase_env: Option<String>,
        force: bool,
    },
    Address {
        keystore: PathBuf,
    },
    Balance {
        keystore: PathBuf,
        rpc: String,
    },
    Send {
        keystore: PathBuf,
        to: String,
        amount: u64,
        fee: Option<u64>,
        fee_rate: u64,
        rpc: String,
        passphrase_env: Option<String>,
    },
    Help,
}

fn parse_wallet_args<I>(args: I) -> Result<WalletCommand, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let Some(sub) = iter.next() else {
        return Ok(WalletCommand::Help);
    };

    match sub.as_str() {
        "--help" | "-h" | "help" => Ok(WalletCommand::Help),
        "keygen" => {
            let mut out: Option<PathBuf> = None;
            let mut passphrase_env: Option<String> = None;
            let mut force = false;

            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--out" => {
                        let val = iter
                            .next()
                            .ok_or_else(|| "--out requires a keystore file path".to_string())?;
                        out = Some(PathBuf::from(val));
                    }
                    "--passphrase-env" => {
                        let val = iter
                            .next()
                            .ok_or_else(|| "--passphrase-env requires an env var name".to_string())?;
                        passphrase_env = Some(val);
                    }
                    "--force" => force = true,
                    "--help" | "-h" => return Ok(WalletCommand::Help),
                    other => return Err(format!("unknown argument for keygen: {other}")),
                }
            }

            let out = out.ok_or_else(|| "keygen requires --out <keystore.json>".to_string())?;
            Ok(WalletCommand::Keygen {
                out,
                passphrase_env,
                force,
            })
        }
        "address" => {
            let mut keystore: Option<PathBuf> = None;
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--keystore" => {
                        let val = iter
                            .next()
                            .ok_or_else(|| "--keystore requires a file path".to_string())?;
                        keystore = Some(PathBuf::from(val));
                    }
                    "--help" | "-h" => return Ok(WalletCommand::Help),
                    other => return Err(format!("unknown argument for address: {other}")),
                }
            }
            let keystore =
                keystore.ok_or_else(|| "address requires --keystore <keystore.json>".to_string())?;
            Ok(WalletCommand::Address { keystore })
        }
        "balance" => {
            let mut keystore: Option<PathBuf> = None;
            let mut rpc = DEFAULT_RPC_URL.to_string();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--keystore" => {
                        let val = iter
                            .next()
                            .ok_or_else(|| "--keystore requires a file path".to_string())?;
                        keystore = Some(PathBuf::from(val));
                    }
                    "--rpc" => {
                        rpc = iter
                            .next()
                            .ok_or_else(|| "--rpc requires a URL".to_string())?;
                    }
                    "--help" | "-h" => return Ok(WalletCommand::Help),
                    other => return Err(format!("unknown argument for balance: {other}")),
                }
            }
            let keystore =
                keystore.ok_or_else(|| "balance requires --keystore <keystore.json>".to_string())?;
            Ok(WalletCommand::Balance { keystore, rpc })
        }
        "send" => {
            let mut keystore: Option<PathBuf> = None;
            let mut to: Option<String> = None;
            let mut amount: Option<u64> = None;
            let mut fee: Option<u64> = None;
            let mut fee_rate: Option<u64> = None;
            let mut rpc = DEFAULT_RPC_URL.to_string();
            let mut passphrase_env: Option<String> = None;

            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--keystore" => {
                        let val = iter
                            .next()
                            .ok_or_else(|| "--keystore requires a file path".to_string())?;
                        keystore = Some(PathBuf::from(val));
                    }
                    "--to" => {
                        let val = iter
                            .next()
                            .ok_or_else(|| "--to requires a qtmc1... address".to_string())?;
                        to = Some(val);
                    }
                    "--amount" => {
                        let val = iter
                            .next()
                            .ok_or_else(|| "--amount requires base units".to_string())?;
                        let parsed = val
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --amount '{val}': {e}"))?;
                        amount = Some(parsed);
                    }
                    "--fee" => {
                        if fee_rate.is_some() {
                            return Err("--fee and --fee-rate are mutually exclusive".to_string());
                        }
                        let val = iter
                            .next()
                            .ok_or_else(|| "--fee requires base units".to_string())?;
                        let parsed = val
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --fee '{val}': {e}"))?;
                        fee = Some(parsed);
                    }
                    "--fee-rate" => {
                        if fee.is_some() {
                            return Err("--fee and --fee-rate are mutually exclusive".to_string());
                        }
                        let val = iter
                            .next()
                            .ok_or_else(|| "--fee-rate requires units per byte".to_string())?;
                        let parsed = val
                            .parse::<u64>()
                            .map_err(|e| format!("invalid --fee-rate '{val}': {e}"))?;
                        if parsed == 0 {
                            return Err("--fee-rate must be at least 1 unit/byte".to_string());
                        }
                        fee_rate = Some(parsed);
                    }
                    "--rpc" => {
                        rpc = iter
                            .next()
                            .ok_or_else(|| "--rpc requires a URL".to_string())?;
                    }
                    "--passphrase-env" => {
                        let val = iter
                            .next()
                            .ok_or_else(|| "--passphrase-env requires an env var name".to_string())?;
                        passphrase_env = Some(val);
                    }
                    "--help" | "-h" => return Ok(WalletCommand::Help),
                    other => return Err(format!("unknown argument for send: {other}")),
                }
            }

            let keystore =
                keystore.ok_or_else(|| "send requires --keystore <keystore.json>".to_string())?;
            let to = to.ok_or_else(|| "send requires --to <qtmc1...>".to_string())?;
            let amount = amount.ok_or_else(|| "send requires --amount <units>".to_string())?;
            let fee_rate = fee_rate.unwrap_or(1);
            Ok(WalletCommand::Send {
                keystore,
                to,
                amount,
                fee,
                fee_rate,
                rpc,
                passphrase_env,
            })
        }
        other => Err(format!("unknown subcommand '{other}' (try --help)")),
    }
}

fn read_passphrase(
    passphrase_env: Option<&str>,
    confirm: bool,
) -> Result<Zeroizing<String>, Box<dyn std::error::Error>> {
    if let Some(var_name) = passphrase_env {
        let val = Zeroizing::new(std::env::var(var_name).map_err(|_| {
            format!("environment variable '{var_name}' is not set for passphrase")
        })?);
        if val.is_empty() {
            return Err("passphrase must not be empty".into());
        }
        return Ok(val);
    }

    let pw1 = Zeroizing::new(rpassword::prompt_password("Keystore passphrase: ")?);
    if pw1.is_empty() {
        return Err("passphrase must not be empty".into());
    }
    if confirm {
        let pw2 = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
        if *pw1 != *pw2 {
            return Err("passphrases did not match".into());
        }
    }
    Ok(pw1)
}

fn print_usage() {
    println!(
        "\
qtmc-wallet — Local Quantum Cash (ML-DSA-65) Signing Wallet CLI

USAGE:
    qtmc-wallet <SUBCOMMAND> [OPTIONS]

SUBCOMMANDS:
    keygen   --out <keystore.json> [--passphrase-env <VAR>] [--force]
    address  --keystore <keystore.json>
    balance  --keystore <keystore.json> [--rpc http://127.0.0.1:9332]
    send     --keystore <keystore.json> --to <qtmc1...> --amount <units> [--fee <units> | --fee-rate <units/byte>] [--rpc http://127.0.0.1:9332] [--passphrase-env <VAR>]"
    );
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cmd = parse_wallet_args(std::env::args().skip(1))?;
    match cmd {
        WalletCommand::Help => {
            print_usage();
        }
        WalletCommand::Keygen {
            out,
            passphrase_env,
            force,
        } => {
            let passphrase = read_passphrase(passphrase_env.as_deref(), true)?;
            let ks = WalletKeystore::generate(&passphrase)?;
            ks.save_to_file(&out, force)?;
            println!("Created encrypted ML-DSA-65 keystore: {}", out.display());
            println!("Address: {}", ks.address);
        }
        WalletCommand::Address { keystore } => {
            let ks = WalletKeystore::load_from_file(&keystore)?;
            println!("{}", ks.address);
        }
        WalletCommand::Balance { keystore, rpc } => {
            let ks = WalletKeystore::load_from_file(&keystore)?;
            let client = RpcClient::new(&rpc)?;
            let bal = client.get_balance(&ks.address)?;
            let schedule = client.get_vesting_schedule(&ks.address)?;

            println!("Address:        {}", bal.address);
            println!("Chain Height:   {:?}", bal.current_height);
            println!("Spendable:      {} units", bal.spendable);
            println!("Locked Vesting: {} units", bal.locked);
            println!("Total:          {} units", bal.total);
            println!("UTXO Tranches:  {}", schedule.tranches.len());
            for tranche in schedule.tranches {
                let status = if tranche.spendable {
                    "spendable"
                } else {
                    "locked"
                };
                println!(
                    "  - {}:{} | value={} | unlock_height={} ({})",
                    tranche.txid, tranche.vout, tranche.value, tranche.unlock_height, status
                );
            }
        }
        WalletCommand::Send {
            keystore,
            to,
            amount,
            fee,
            fee_rate,
            rpc,
            passphrase_env,
        } => {
            let passphrase = read_passphrase(passphrase_env.as_deref(), false)?;
            let summary = send_from_keystore(&keystore, &passphrase, &to, amount, fee, fee_rate, &rpc)?;
            println!("Transaction accepted: {}", summary.txid);
            println!("From:        {}", summary.from);
            println!("To:          {}", summary.to);
            println!("Amount:      {} units", summary.amount);
            println!("Fee:         {} units", summary.fee);
            println!("Tx size:     {} bytes", summary.tx_size);
            println!("Change:      {} units", summary.change);
            println!("Inputs used: {}", summary.inputs_used);
            println!("Mempool:     {}", summary.mempool_size);
        }
    }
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
    fn parses_keygen_address_balance_and_send() {
        assert_eq!(
            parse_wallet_args(to_args(&["keygen", "--out", "w.json"])).unwrap(),
            WalletCommand::Keygen {
                out: PathBuf::from("w.json"),
                passphrase_env: None,
                force: false,
            }
        );

        assert_eq!(
            parse_wallet_args(to_args(&["address", "--keystore", "w.json"])).unwrap(),
            WalletCommand::Address {
                keystore: PathBuf::from("w.json"),
            }
        );

        assert_eq!(
            parse_wallet_args(to_args(&["balance", "--keystore", "w.json"])).unwrap(),
            WalletCommand::Balance {
                keystore: PathBuf::from("w.json"),
                rpc: DEFAULT_RPC_URL.to_string(),
            }
        );

        assert_eq!(
            parse_wallet_args(to_args(&[
                "send",
                "--keystore",
                "w.json",
                "--to",
                "qtmc10000000000000000000000000000000000000000",
                "--amount",
                "1000",
                "--fee",
                "10",
                "--rpc",
                "http://127.0.0.1:9332",
            ]))
            .unwrap(),
            WalletCommand::Send {
                keystore: PathBuf::from("w.json"),
                to: "qtmc10000000000000000000000000000000000000000".to_string(),
                amount: 1000,
                fee: Some(10),
                fee_rate: 1,
                rpc: "http://127.0.0.1:9332".to_string(),
                passphrase_env: None,
            }
        );

        // send without --fee parses with fee: None (auto-fee)
        match parse_wallet_args(to_args(&[
            "send",
            "--keystore",
            "w.json",
            "--to",
            "qtmc1000000000000000000000000000000000000000",
            "--amount",
            "1000",
            "--fee-rate",
            "2",
            "--rpc",
            "http://127.0.0.1:9332",
        ]))
        .unwrap()
        {
            WalletCommand::Send {
                keystore,
                to,
                amount,
                fee,
                fee_rate,
                rpc,
                passphrase_env,
            } => {
                assert_eq!(keystore, PathBuf::from("w.json"));
                assert_eq!(to, "qtmc1000000000000000000000000000000000000000");
                assert_eq!(amount, 1000);
                assert_eq!(fee, None);
                assert_eq!(fee_rate, 2);
                assert_eq!(rpc, "http://127.0.0.1:9332");
                assert_eq!(passphrase_env, None);
            }
            other => panic!("unexpected command: {other:?}"),
        };
    }

    #[test]
    fn rejects_missing_required_flags() {
        assert!(parse_wallet_args(to_args(&["keygen"])).is_err());
        assert!(parse_wallet_args(to_args(&["address"])).is_err());
        assert!(parse_wallet_args(to_args(&["balance"])).is_err());
        // --amount is still required even without --fee
        assert!(parse_wallet_args(to_args(&["send", "--keystore", "w.json"])).is_err());
    }

    #[test]
    fn send_fee_and_fee_rate_mutually_exclusive() {
        assert!(parse_wallet_args(to_args(&[
            "send",
            "--keystore",
            "w.json",
            "--to",
            "qtmc1000000000000000000000000000000000000000",
            "--amount",
            "1000",
            "--fee",
            "10",
            "--fee-rate",
            "2",
        ]))
        .is_err());
    }

    #[test]
    fn rejects_fee_rate_zero() {
        assert!(parse_wallet_args(to_args(&[
            "send",
            "--keystore",
            "w.json",
            "--to",
            "qtmc1000000000000000000000000000000000000000",
            "--amount",
            "1000",
            "--fee-rate",
            "0",
        ]))
        .is_err());
    }
}
