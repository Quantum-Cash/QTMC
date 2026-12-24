# Quantum Cash (QTMC)

Quantum Cash is a transparent, post-quantum Layer-1 cryptocurrency. Every transaction is signed with **ML-DSA-65 (NIST FIPS 204)**, a lattice signature scheme designed to stay secure against quantum computers. Blocks are produced by SHA3-256 proof-of-work every ~30 seconds.

- **Ticker:** QTMC · **Max supply:** 21,000,000 · **Decimals:** 8 (1 QTMC = 100,000,000 base units)
- **Signatures:** ML-DSA-65 via the pure-Rust [`fips204`](https://crates.io/crates/fips204) crate · **Hashing:** SHA-256 / SHA3-256
- **Ledger:** transparent UTXO model, no admin, pause or freeze keys
- **Written in:** Rust, `#![forbid(unsafe_code)]`
- **License:** Apache-2.0

Full protocol rules are in [PROTOCOL.md](PROTOCOL.md).

**Links:** website [www.qtmc.fyi](https://www.qtmc.fyi) · public read-only API `https://api.qtmc.fyi/v1/stats` · MCP server for AI assistants `https://mcp.qtmc.fyi/mcp` · seed `seed1.qtmc.fyi:9333`

> **Experimental software.** Quantum Cash is an experimental, community-run project, provided "as is" with no warranty. The public seed node (`seed1.qtmc.fyi`) and any public API or MCP endpoints are run on a best-effort basis: they may be slow, change, or go offline at any time without notice. Run your own node, keep your own wallet backups, and don't depend on these services for anything critical. See [Disclaimer](#disclaimer).

## What's in this repository

**Just want a wallet?** Download the [desktop wallet](#desktop-wallet-windows-mac-and-linux) for Windows, Mac or Linux.

The main Rust crate builds three programs, and `wallet-app/` holds the desktop wallet:

| Binary | What it does |
|---|---|
| `qtmc-node` | Full node: validates and stores the chain, P2P on port 9333, local JSON-RPC on `127.0.0.1:9332`, optional miner |
| `qtmc-wallet` | Command-line wallet: create a keystore, check balance, send QTMC. Keys never leave your machine. |
| `qtmc-mcp-wallet` | Local MCP (Model Context Protocol) wallet server over stdio, so an AI assistant can query balances and prepare transfers that you sign locally |

## Build

Requires Rust 1.85 or newer.

```bash
cargo build --release
# binaries in target/release/: qtmc-node, qtmc-wallet, qtmc-mcp-wallet
cargo test
```

Or build the node image with Docker: `docker build -t qtmc-node:local .`

## Run a node

```bash
./target/release/qtmc-node --data-dir ./data --peer seed1.qtmc.fyi:9333
```

On first start the node builds mainnet Block 0 from the genesis file compiled into the binary, checks it against the expected hash `709f4daf2412e5b7129838fb736639c9ddc8af3076cbf9cf14e1409f5d70e82c`, then syncs the chain from its peers. No manifest or extra files are needed.

With Docker:

```bash
docker run -d --name qtmc-node --restart unless-stopped \
  -p 9333:9333 -v qtmc-data:/data qtmc-node:local \
  --data-dir /data --rpc-bind 127.0.0.1:9332 --peer seed1.qtmc.fyi:9333
```

or simply `docker compose up -d` (it peers with seed1 by default; set `QTMC_PEER=host:port` to use another seed).

- Open TCP **9333** if you want other nodes to connect to you (optional; outbound-only nodes work fine).
- The JSON-RPC server only binds to loopback. Never expose port 9332 to the internet.
- `--peer` accepts an IP or a DNS name and can be repeated.

### Finding other nodes

Your node asks the nodes it connects to for other public nodes, connects to up to 4 of them and remembers them in `peers.json` in its data directory. If a seed goes offline, nodes that have found each other keep working.

- **Port 9333 closed on your router?** Nothing to do. Your node syncs, mines and sends as before over outbound connections, and it is not listed to others. Opening the port helps the network, because only reachable nodes can be found.
- **Privacy:** if your node can be reached on its P2P port, its IP address and port are passed on to other nodes. Nodes you connect to also see your IP address, as in any peer-to-peer network. To connect only to your `--peer` nodes and never be listed, add `--no-discovery` (or set the environment variable `QTMC_DISCOVERY=off`).

### Seed nodes

Public seed nodes (P2P port 9333):

| Seed | Address |
|---|---|
| seed1 | `seed1.qtmc.fyi:9333` |

Use one or more as `--peer`. More seeds will be added here as the network grows.

### Upgrading

**v0.1.12 (recommended).** The chain takes much less disk space: each block is saved once in a compact
format instead of twice as text. In our test, empty blocks need about 3.5 times less space and blocks
with payments about 7 times less. An existing database is converted automatically at the first start,
which takes a few seconds to a minute; the RPC and P2P ports open afterwards. It is safe to interrupt.
**This is one-way: older versions cannot open a converted database.** To be able to go back, stop the
node and copy its data directory before you upgrade (or sync again from the network). No consensus
rule, block, transaction or P2P message format changed, so this version works with older nodes.

**v0.1.11 (optional).** Adds the Mac version of the desktop wallet. Also fixes nodes that run directly
on macOS or BSD, without Docker: read timeouts on incoming connections had no effect. Nodes on Linux,
Windows and in Docker need no update. No consensus rule, block, transaction or P2P message format
changed.

**v0.1.10 (recommended for public seeds; optional for others).** Adds the
[desktop wallet](#desktop-wallet-windows-mac-and-linux). A node now accepts up to 100 wallet apps in
addition to 32 other nodes, so wallets can't use up the places for miners. Also fixes nodes that run
directly on Windows, without Docker: they dropped an outgoing connection after 2 quiet seconds and
reconnected again and again. No consensus rule, block, transaction or P2P message format changed:
rebuild and restart on your existing data directory.

**v0.1.9 (important for every node: please update).** Fixes a bug that could stop a node from
following the chain. A specially altered copy of a valid block could make a node refuse the genuine
block, and everything built on it, permanently. No coins could be stolen or created. The node now
refuses only the altered copy. A node that was already stuck forgets the wrong mark when it restarts
on this version, then syncs normally. No consensus rule, block, transaction or P2P message format
changed: rebuild and restart on your existing data directory.

**v0.1.8.** Nodes now find each other: see
[Finding other nodes](#finding-other-nodes). Before, a node knew only its `--peer` addresses, so it
was cut off when the seed was down. **If port 9333 is reachable from the internet, your node's IP
address is now passed on to other nodes**; `--no-discovery` turns this off. Earlier versions keep
working with v0.1.8 nodes, but they do not find other nodes by themselves. A connection that stops
accepting data is now closed instead of delaying block announcements to everyone else. No consensus
rule, block or transaction format changed: rebuild and restart on your existing data directory.

**v0.1.7 (recommended for miners).** `--mine` now uses several CPU cores. By default it uses every
CPU thread available to the process except one, so **expect much higher CPU use after upgrading**.
Set `--mine-threads <N>` to choose the number yourself (`--mine-threads 1` uses one core, as before).
Each core is also about 20% faster than in v0.1.6 on our test machine, and the log shows your speed
once a minute. A miner started with `--peer` on an old chain (tip more than 2 hours old, such as a new
data directory) now waits until it has synced before it mines, so it no longer builds blocks on an
outdated tip. No consensus rule, block, transaction or P2P message format changed: rebuild and restart
on your existing data directory.

**v0.1.6 (recommended for nodes that accept inbound connections).** The limit on inbound connections
per IP and the 1-hour bans now apply to the IP address. Before, they were tracked by IP and port, so
they did not hold. A node now accepts up to 4 inbound connections from one IP (32 in total), which
leaves room for several miners behind one home or office IP. If you run more than 4, connect one node
to the seed and point the others at it with `--peer`. Nodes that do not open port 9333 to the internet
can upgrade whenever convenient. No consensus rule, block, transaction or P2P message format changed:
rebuild and restart on your existing data directory.

**v0.1.5 (recommended for new and syncing nodes).** Fixes a slow first sync. A new node announced
every block it applied back to the node that had just sent it. On a fast machine this hit the peer's
rate limit: the peer disconnected after several hundred blocks, and the wait before reconnecting grew
to 5 minutes, so the sync looked stuck. Nodes no longer announce a block back to its sender or
announce old blocks while catching up, they no longer request the same blocks twice during a sync,
and they accept these announcements from older versions. If your node still waits between batches,
restart it once and keep your data directory. No consensus rule, block, transaction or P2P message
format changed: rebuild and restart on your existing data directory.

**v0.1.4 (recommended for every node, especially miners).** Adds finality: a node never switches to
a chain that would undo more than **100 blocks** (about 50 minutes) of its own chain. A miner who
mines in secret and publishes a longer chain later can no longer rewrite more than the last 100
blocks. This applies only while your node's tip is less than 2 hours old, so a node that is syncing,
was offline or was stuck still follows the chain with the most work and catches up by itself. If your
node was cut off from the network while it kept mining and now logs `ERROR finality: refusing a
reorg`, compare its tip with `https://api.qtmc.fyi/v1/tip`. If the public network is on the other
chain, restart your node **once** with `--allow-deep-reorg` (or resync on a fresh data directory),
then restart it without the flag. For large payments, wait 100 confirmations. Also adds a read-only
`get_network_health` RPC (tip age, blocks in the last hour, 1 h vs 24 h hashrate, top miner share,
finality status), and `get_chain_info` now reports `finality_active` and `finalized_height`. No block,
transaction or P2P message format changed: rebuild and restart on your existing data directory.

**v0.1.3 (recommended for every node, especially miners).** Fixes two fork-handling bugs. (1) When
two miners found a block at the same height at the same moment, a node that received both on
different connections could corrupt its block index and stop accepting new blocks ("block not
found"). Block handling is now serialized, a chain switch is applied all-or-nothing, only blocks that
really break consensus rules are rejected, and a tie keeps the block seen first. On startup the node
checks its recent chain and repairs the damage left by the old bug, then switches to the chain with
the most work. (2) A node whose own branch was long could loop re-downloading blocks it already had
and get disconnected by the peer's rate limit; sync now continues from the last block received. Same
chain and protocol as v0.1.2: rebuild and restart on your existing data directory.

**v0.1.2 (optional, no node behaviour change).** The Docker image now also contains
`qtmc-wallet` and `qtmc-mcp-wallet`, so you can create a wallet and send without installing
Rust (see [Wallet with Docker](#wallet-with-docker-no-rust)). Adds a read-only `get_miner_stats`
RPC (block share per coinbase address over the last N blocks). The default seed is now
`seed1.qtmc.fyi`. Same chain and protocol as v0.1.1; rebuild whenever convenient.

**v0.1.1 (recommended for every node, especially miners).** Fixes chain sync after a fork: a v0.1.0
node that ended up on a different branch than its peer could reject the peer's Block 0, disconnect
and redial in a loop, and never rejoin the network. v0.1.1 finds the common ancestor with a block
locator, re-joins the chain with the most work automatically, ignores blocks it already has, and
backs off when a peer keeps failing. It also adds a read-only `get_supply_stats` RPC (supply,
circulating, halving countdown, difficulty, hashrate). v0.1.1 talks to v0.1.0 peers; no chain
reset is needed.

```bash
git pull && cargo build --release     # or: docker compose build && docker compose up -d
```

Your data directory is kept. Restart the node after rebuilding.

## Mine

Add `--mine <your qtmc1… address>` to the node command. Block rewards (currently 2.27864583 QTMC per block, halving every 4 years) become spendable after 100 blocks.

```bash
./target/release/qtmc-node --data-dir ./data --peer seed1.qtmc.fyi:9333 --mine <your-qtmc1-address>
```

The miner uses all CPU threads but one. Add `--mine-threads <N>` to use fewer (cooler, quieter, less power) or more. In Docker, a CPU limit such as `docker run --cpus 4` lowers the default too. A new node syncs first and then starts mining; once a minute the log shows your speed, for example `miner: 10.50 MH/s on 3 thread(s)`.

## Desktop wallet (Windows, Mac and Linux)

QTMC Wallet is an app with a normal window: create or open a wallet, send, receive, see your payments and mining rewards, and search transactions, addresses and blocks.

**Download:** [github.com/Quantum-Cash/QTMC/releases](https://github.com/Quantum-Cash/QTMC/releases)

- **Windows 10 or 11 (64-bit):** unpack the zip file and open `QTMC-Wallet.exe`. The app is not signed with a paid certificate, so Windows may show a warning. Compare the file's SHA-256 with `SHA256SUMS.txt` on the download page first, then choose "More info" and "Run anyway".
- **Mac (macOS 11 or newer, Apple chip or Intel):** unpack the zip file and move `QTMC Wallet` to Applications. The app is not signed with a paid certificate, so macOS stops it the first time. Compare the SHA-256 first, open the app once, then go to System Settings, "Privacy & Security", and choose "Open Anyway".
- **Linux (64-bit, glibc 2.31 or newer, with a desktop):** unpack the tar.gz file and run `./qtmc-wallet-app`.

The app checks the chain itself, so the first start downloads all blocks. Your keys never leave your computer. It opens wallet files made with `qtmc-wallet`, and the other way round. It connects only to the nodes in its settings, does not mine and collects no statistics. How it works and how to build it yourself: [wallet-app/README.md](wallet-app/README.md).

## Wallet (command line)

```bash
# create a new encrypted keystore (asks for a passphrase)
qtmc-wallet keygen --out my-wallet.json
qtmc-wallet address --keystore my-wallet.json

# balance and send (talks to your local node's RPC)
qtmc-wallet balance --keystore my-wallet.json
qtmc-wallet send --keystore my-wallet.json --to <qtmc1…> --amount 100000000
```

`--amount` is in base units (100000000 = 1 QTMC). The fee is computed automatically at the minimum relay fee of 1 base unit per byte, about 0.000055 QTMC for a normal send. Use `--fee-rate <units/byte>` to pay more, or `--fee <units>` to set it exactly.

### Wallet with Docker (no Rust)

The `qtmc-node:local` image you build for the node also ships `qtmc-wallet`. Run it with
`--entrypoint qtmc-wallet` and mount the folder where the keystore should live at `/wallet`.

```bash
# Linux / macOS (run in the folder where you want my-wallet.json)
docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD":/wallet -w /wallet \
  --entrypoint qtmc-wallet qtmc-node:local keygen --out my-wallet.json
```

```powershell
# Windows PowerShell
docker run --rm -it -v "${PWD}:/wallet" -w /wallet `
  --entrypoint qtmc-wallet qtmc-node:local keygen --out my-wallet.json
```

To send, join the network of your running node container (named `qtmc-miner` here) so the
wallet can reach its loopback-only RPC:

```bash
docker run --rm -it --network container:qtmc-miner --user "$(id -u):$(id -g)" \
  -v "$PWD":/wallet -w /wallet --entrypoint qtmc-wallet qtmc-node:local \
  send --keystore my-wallet.json --to <qtmc1…> --amount 100000000
```

On Linux, `--user "$(id -u):$(id -g)"` lets the container (which otherwise runs as uid 10001)
write the keystore into your own folder. Windows PowerShell: drop `--user`, use `${PWD}` and
backticks.

**Back up your wallet.** The keystore file is encrypted with your passphrase (Argon2id + AES-256-GCM). You need **both** the file and the passphrase to spend. Keep a copy of the file offline (for example on an encrypted USB drive) and store the passphrase separately. If you lose either one, the coins cannot be recovered by anyone.

## MCP wallet (for AI assistants)

`qtmc-mcp-wallet --rpc-url http://127.0.0.1:9332` speaks MCP over stdio. Tools: `get_chain_info`, `get_balance`, `get_utxos`, `validate_address`, `create_and_sign_transfer`, `submit_transfer`. Signing happens locally inside this process; nothing secret is sent over the network.

## Tokenomics

- **Public emission (90%, 18.9M QTMC):** block rewards of 2.27864583 QTMC, halving every 4,147,200 blocks (~4 years).
- **Founder allocation (10%, 2.1M QTMC):** created in Block 0 across 10 wallets. 2% of supply was liquid at genesis; the remaining 8% unlocks linearly over 12 months, enforced by consensus (`unlock_height`).
- No pre-sale, no admin keys, no ability to freeze or reverse transactions.

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability.

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Disclaimer

- Quantum Cash is **experimental software**, provided "as is", without warranty of any kind (see the Apache-2.0 licence). It may contain bugs, and network rules may change through coordinated upgrades.
- **No uptime guarantee.** Public seed nodes and any public API or MCP endpoints are run on a best-effort basis. They may be slow, change, or go offline at any time without notice, and their data may lag the chain. The seed only helps new nodes find the network; a synced node with peers keeps working without it. For anything important, use your own node.
- **You control your keys.** Lost keystore files or passphrases cannot be recovered by anyone. Keep offline backups.
- Cryptocurrency carries real financial risk. Nothing in this repository is investment advice or an offer to buy or sell anything.
