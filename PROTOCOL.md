# Quantum Cash Protocol

This document describes the consensus and relay rules implemented by `qtmc-node`. The code is the reference; if the two disagree, the code wins and this document is a bug.

## 1. Parameters

| Parameter | Value |
|---|---|
| Ticker | QTMC |
| Max supply | 21,000,000 QTMC (2,100,000,000,000,000 base units) |
| Decimals | 8 |
| Target block time | 30 s (2,880 blocks/day, 86,400 per 30-day month) |
| Signatures | ML-DSA-65 (FIPS 204): public key 1,952 B, signature 3,309 B |
| Block / tx / merkle hashing | SHA-256 |
| Proof-of-work hash | SHA3-256 |
| Address | `qtmc1` + hex(SHA3-256(public_key)[0..20]) (45 characters) |
| P2P port / RPC port | 9333 / 9332 (RPC loopback only) |
| P2P protocol version | 2 |

There are no admin, pause, freeze or override keys in consensus. The ledger is transparent UTXO.

## 2. Genesis

Mainnet Block 0 is built deterministically from `genesis/mainnet_genesis.json` (genesis timestamp and the 10 founder addresses), the fixed mainnet genesis target and `nonce = 0`. The file is compiled into the binary. A node refuses to start unless the rebuilt Block 0 hash equals:

```
709f4daf2412e5b7129838fb736639c9ddc8af3076cbf9cf14e1409f5d70e82c
```

and refuses an existing data directory whose stored Block 0 differs. `chain_id = SHA-256("QTMC_CHAIN_ID_V1" || block0_hash)` is bound into every transaction signature and the P2P handshake, so transactions cannot be replayed across chains.

## 3. Block production

- **Proof-of-work:** `pow_hash = SHA3-256("QTMC_POW_V1" || version || height || prev_hash || merkle_root || timestamp || target || nonce)` with fixed-width little-endian integers. Valid when `pow_hash <= target` (big-endian). The block id is `SHA-256("QTMC_BLOCK_V2" || same fields)`.
- **Target:** 256-bit value in every header. Easiest allowed target `POW_LIMIT = 2^252`; mainnet genesis target `2^233`.
- **Difficulty (per-block EMA):** `new_target = prev_target * (N*T + st - T) / (N*T)` with `N = 48`, `T = 30 s`, `st = clamp(ts - parent_ts, -10T, +10T)`, capped at `POW_LIMIT`, never zero. The header target must equal this value exactly.
- **Timestamps:** greater than the median of the last 11 blocks, and at most 300 s ahead of the validator's clock.
- **Subsidy:** 227,864,583 base units (2.27864583 QTMC) per block for heights 1 to 4,147,200, halving every 4,147,200 blocks (~4 years), zero after 64 halvings. Total public emission is just under 18.9M QTMC. A coinbase may claim at most `subsidy + fees` of the included transactions.
- **Coinbase maturity:** non-genesis coinbase outputs unlock at `created_height + 100`.
- **Block limits:** at most 5,000 transactions including the coinbase, and at most 4 MiB measured as `serde_json::to_vec(&block).len()`.

## 4. Founder allocation and vesting

- 10% of supply (2,100,000 QTMC) is created in Block 0, split equally across 10 founder addresses (210,000 each).
- 2% of supply (42,000 per address) is spendable from Block 0.
- 8% of supply (168,000 per address) unlocks in 12 equal monthly tranches (14,000 every 86,400 blocks), enforced in consensus: an output with `unlock_height > current_height` cannot be spent.

## 5. Transactions

- Inputs reference previous outputs and carry the ML-DSA-65 public key and signature; the input's public key must hash to the output's address.
- The signature covers `SHA-256("QTMC_TX_V1" || chain_id || version || inputs (without signatures) || outputs)`.
- Max transaction size: 100,000 bytes. Validation runs cheap structural, UTXO and `unlock_height` checks before signature verification.
- Fees are `sum(inputs) - sum(outputs)`. Any fee, including zero, is valid in a block.

## 6. Relay policy (not consensus)

- **Minimum relay fee:** 1 base unit per serialized byte. Nodes do not accept or relay transactions below it (a typical send is ~5.5 KB, so ~0.000055 QTMC). The bundled wallets compute this automatically.
- Accepted transactions are gossiped to all peers except the sender. Invalid signatures, wrong `chain_id` or malformed transactions add to the sending peer's misbehaviour score; duplicates, missing inputs or a full mempool are dropped without penalty. A bounded recently-seen txid cache prevents relay loops.
- Repeated transactions: the merkle root repeats the last entry of an odd level, so a block copy with a repeated tail can keep the genuine block's hash. Nodes refuse a block in which two paired merkle entries are equal at any level, without marking that hash as invalid. Such a block was never valid (it spends the same inputs twice).
- Finality: fork choice never undoes more than `MAX_REORG_DEPTH = 100` blocks of the active chain while the active tip is at most 2 h old (`FINALITY_TIP_MAX_AGE_SECS = 7200`); older tips follow the most-work chain. Refused branches are valid blocks (not banned), are not retried, and the peers that sent them are not penalised. `--allow-deep-reorg` turns the rule off for one run (recovery for a node that was cut off).
- Mempool limits: 10,000 transactions / 50 MB. Confirmed transactions are removed on block connect; transactions from disconnected blocks are re-added after a reorg if still valid.

## 7. P2P

- Handshake (`Version` / `VerAck`) checks protocol version, network, genesis hash and `chain_id` before anything else.
- Limits: 32 inbound nodes and, counted apart, 100 inbound wallet apps; 8 outbound peers; at most 4 inbound per IP (both kinds together), per-peer token-bucket rate limit, frame size capped at the max block size, misbehaving peers banned for 1 hour.
- A peer whose `user_agent` starts with `qtmc-wallet/` counts as a wallet app, everything else as a node. The name is only the peer's own claim: it shares out connections and gives no trust.
- Blocks are announced by header; peers fetch missing blocks with `GetBlocks` (up to 500 per response) and verify proof-of-work before storing.
- Peer discovery (optional, protocol version unchanged): a node may add `discovery: { listen_port, nonce }` to its `Version` message; `listen_port` 0 means "do not list me". `GetAddr` and `Addr { addrs: ["ip:port", ...] }` may be sent only to peers that included this field, because older nodes disconnect on unknown message types. A node shares only addresses with which it completed a handshake itself in the last 3 hours, at most 100 per message, public IPs and ports >= 1024 only. It opens up to 4 connections to discovered nodes, in addition to the 8 configured outbound peers.
