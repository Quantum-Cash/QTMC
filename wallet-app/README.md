# QTMC Wallet

Desktop wallet for Quantum Cash on Windows, macOS and Linux. It creates and opens wallet files, sends and
receives coins, lists the payments of a wallet, and searches transactions, addresses and blocks.

## How it works
- **Own node inside.** The app runs the node library in the same process and checks the chain itself.
  It dials the nodes in its settings (default `seed1.qtmc.fyi:9333`), accepts no connections, opens no
  RPC port and does not mine. Peer discovery is off.
- **Keys stay local.** Wallet files have the same format as the `qtmc-wallet` command. The passphrase
  is asked for every payment, and the key is wiped from memory after signing.
- **Payment index.** `payments.redb` is built from the node's chain. The newest 120 blocks are kept in
  memory, because a competing branch can still replace them. The file can be deleted at any time.
- **Sent payments.** `sent.json` holds signed transactions until they have 100 confirmations. The app
  offers waiting ones to the network again after a reconnect or restart.
- **Large amounts.** One transaction can use 18 coins (100 KB limit), so the app splits larger amounts.

| File | Content |
|---|---|
| `src/engine.rs` | node, sync state, sending, search |
| `src/index.rs` | payment index |
| `src/payment.rs` | choosing coins and fees |
| `src/pending.rs` | payments that are not final yet |
| `src/ui.rs` | the window |

## Build and test
```bash
cargo test                 # includes a test against a mining node on this computer
cargo run --release
./package.sh               # Windows zip, Linux tar.gz and checksums in dist/
./package-macos.sh         # on a Mac: one app for Apple chips and Intel, as a zip in dist/
```
On Linux, building needs a C compiler. Try it on a local test network with
`--devnet --peer 127.0.0.1:<port> --data-dir <folder>`; the folder needs a copy of that network's
`chain.redb`, because every test network has its own first block.
