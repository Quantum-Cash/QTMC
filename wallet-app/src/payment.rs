//! Turning "send this amount" into one or more transactions.
//!
//! A post-quantum signature and key take about 5.3 KB per coin spent, and a transaction may be
//! at most 100 KB, so one transaction can use 18 coins. Miners own many small coins, so a larger
//! amount is sent as several transactions to the same address.

use qtmc_node::node::UtxoView;
use qtmc_node::wallet::estimate_transfer_size;
use qtmc_node::{MAX_TX_BYTES, MIN_RELAY_FEE_PER_BYTE};

/// More than this is refused: the user should send a smaller amount first.
pub const MAX_PARTS: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub coins: Vec<UtxoView>,
    pub amount: u64,
    pub fee: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub to: String,
    pub parts: Vec<Part>,
}

impl Plan {
    pub fn amount(&self) -> u64 {
        self.parts.iter().map(|p| p.amount).sum()
    }
    pub fn fee(&self) -> u64 {
        self.parts.iter().map(|p| p.fee).sum()
    }
}

fn fee_for(coins: usize) -> u64 {
    // Always sized with a change output, so the fee never falls below the network minimum.
    estimate_transfer_size(coins, true) as u64 * MIN_RELAY_FEE_PER_BYTE
}

pub fn max_coins_per_tx() -> usize {
    let per_coin = estimate_transfer_size(1, true) - estimate_transfer_size(0, true);
    (MAX_TX_BYTES - estimate_transfer_size(0, true)) / per_coin
}

/// Coins worth spending, largest first. A coin worth less than the fee it adds is skipped.
fn usable(coins: &[UtxoView]) -> Vec<UtxoView> {
    let own_cost = fee_for(1);
    let mut coins: Vec<_> = coins.iter().filter(|c| c.spendable && c.value > own_cost).cloned().collect();
    coins.sort_by(|a, b| b.value.cmp(&a.value).then_with(|| a.txid.cmp(&b.txid)).then(a.vout.cmp(&b.vout)));
    coins
}

/// The most that can be sent at once, after fees.
pub fn max_sendable(coins: &[UtxoView]) -> u64 {
    usable(coins)
        .chunks(max_coins_per_tx())
        .take(MAX_PARTS)
        .map(|c| c.iter().map(|u| u.value).sum::<u64>() - fee_for(c.len()))
        .sum()
}

pub fn plan(coins: &[UtxoView], to: &str, amount: u64) -> Result<Plan, String> {
    if amount == 0 {
        return Err("The amount must be more than zero.".into());
    }
    let coins = usable(coins);
    let mut parts = Vec::new();
    let mut left = amount;
    let mut start = 0;
    while left > 0 {
        if parts.len() == MAX_PARTS {
            return Err("Your balance is made of too many small coins to send this much at once. Send a smaller amount first.".into());
        }
        let mut used: Vec<UtxoView> = Vec::new();
        let mut sum = 0u64;
        while used.len() < max_coins_per_tx() && start < coins.len() {
            sum = sum.checked_add(coins[start].value).ok_or("The amount is too large.")?;
            used.push(coins[start].clone());
            start += 1;
            if left.checked_add(fee_for(used.len())).is_some_and(|needed| sum >= needed) {
                break;
            }
        }
        if used.is_empty() {
            return Err("You don't have enough available coins for this amount plus the network fee.".into());
        }
        let fee = fee_for(used.len());
        let part = left.min(sum - fee);
        left -= part;
        parts.push(Part { coins: used, amount: part, fee });
    }
    Ok(Plan { to: to.to_string(), parts })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coin(n: u32, value: u64) -> UtxoView {
        UtxoView { txid: format!("{n:064x}"), vout: 0, value, address: "a".into(), unlock_height: 0, spendable: true }
    }

    #[test]
    fn small_amount_uses_one_transaction() {
        let coins = [coin(1, 1_000_000), coin(2, 5_000_000)];
        let p = plan(&coins, "x", 2_000_000).unwrap();
        assert_eq!(p.parts.len(), 1);
        assert_eq!(p.parts[0].coins.len(), 1);
        assert_eq!(p.amount(), 2_000_000);
        assert_eq!(p.fee(), estimate_transfer_size(1, true) as u64);
    }

    #[test]
    fn transactions_never_exceed_the_size_limit() {
        let n = max_coins_per_tx();
        assert!(estimate_transfer_size(n, true) <= MAX_TX_BYTES);
        assert!(estimate_transfer_size(n + 1, true) > MAX_TX_BYTES);
        assert_eq!(n, 18);
    }

    #[test]
    fn large_amount_is_split_and_adds_up() {
        let coins: Vec<_> = (0..100).map(|n| coin(n, 227_864_583)).collect();
        let amount = 80 * 227_864_583;
        let p = plan(&coins, "x", amount).unwrap();
        assert_eq!(p.amount(), amount);
        assert_eq!(p.parts.len(), 5);
        let mut seen = std::collections::HashSet::new();
        for part in &p.parts {
            assert!(part.coins.len() <= max_coins_per_tx());
            assert!(part.coins.iter().map(|c| c.value).sum::<u64>() >= part.amount + part.fee);
            assert!(part.coins.iter().all(|c| seen.insert(c.txid.clone())), "a coin is used twice");
        }
    }

    #[test]
    fn the_maximum_can_be_sent_and_one_more_unit_cannot() {
        for n in [1, 17, 18, 19, 40] {
            let coins: Vec<_> = (0..n).map(|i| coin(i, 300_000 + u64::from(i))).collect();
            let max = max_sendable(&coins);
            assert_eq!(plan(&coins, "x", max).unwrap().amount(), max, "{n} coins");
            assert!(plan(&coins, "x", max + 1).is_err(), "{n} coins");
        }
        assert_eq!(max_sendable(&[]), 0);
        assert!(plan(&[], "x", 1).is_err());
    }

    #[test]
    fn locked_and_worthless_coins_are_left_alone() {
        let mut locked = coin(1, 9_000_000);
        locked.spendable = false;
        assert_eq!(max_sendable(&[locked, coin(2, 100)]), 0);
    }

    #[test]
    fn too_many_parts_are_refused() {
        let coins: Vec<_> = (0..(MAX_PARTS as u32 + 1) * 18).map(|n| coin(n, 1_000_000)).collect();
        assert!(plan(&coins, "x", max_sendable(&coins) + 1).unwrap_err().contains("too many small coins"));
    }
}
