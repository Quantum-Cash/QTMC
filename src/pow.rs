//! SHA3-256 proof-of-work primitives: 256-bit targets, per-block difficulty
//! adjustment (signed-interval EMA), median-time-past, and nonce grinding.
//!
//! All arithmetic is integer-only and deterministic. Targets are 256-bit
//! big-endian byte arrays; a block is valid when `pow_hash <= target`.

use crate::{BlockHeader, TARGET_BLOCK_TIME_SECS};

/// 256-bit big-endian proof-of-work target.
pub type Target = [u8; 32];

/// EMA smoothing window `N` (denominator is `N * T`).
pub const DIFFICULTY_EMA_WINDOW: u64 = 48;
/// Solve-time clamp, in multiples of the target block time (symmetric, signed).
pub const SOLVETIME_CLAMP_FACTOR: u64 = 10;
/// Number of ancestor timestamps used for median-time-past.
pub const MTP_WINDOW: usize = 11;
/// Maximum seconds a block timestamp may lead the validating node's clock.
pub const MAX_FUTURE_BLOCK_TIME_SECS: u64 = 300;

/// Easiest target any block may ever use (`2^252`, about 16 expected hashes).
pub const POW_LIMIT: Target = target_with_leading_zero_bits(4);
/// Mainnet genesis target: 23 leading zero bits (`2^233`), i.e. 2^23 = 8,388,608 expected
/// SHA3-256 hashes per block (inside the calibrated 5M-10M range). Measured at ~1.34 MH/s per
/// core on the reference build machine this is ~6 s/block; on 0.3-0.55 MH/s home hardware it is
/// ~15-28 s. Per-block EMA difficulty converges from here.
pub const MAINNET_GENESIS_TARGET: Target = target_with_leading_zero_bits(23);
/// Devnet genesis target: the easiest allowed target so tests and demos mine instantly.
pub const DEVNET_GENESIS_TARGET: Target = POW_LIMIT;

/// Largest target with at least `bits` leading zero bits (`2^(256-bits) - 1`).
pub const fn target_with_leading_zero_bits(bits: u32) -> Target {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let bit_start = (i as u32) * 8;
        out[i] = if bits >= bit_start + 8 {
            0x00
        } else if bits <= bit_start {
            0xFF
        } else {
            0xFF >> (bits - bit_start)
        };
        i += 1;
    }
    out
}

/// True when `pow_hash <= target` (big-endian numeric comparison).
pub fn meets_target(pow_hash: &[u8; 32], target: &Target) -> bool {
    pow_hash <= target
}

fn to_limbs(t: &Target) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&t[i * 8..i * 8 + 8]);
        *limb = u64::from_be_bytes(b);
    }
    limbs
}

fn from_limbs(limbs: &[u64; 4]) -> Target {
    let mut out = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

/// Computes `target * numer / denom` with a 320-bit intermediate.
/// Returns `None` when the result does not fit in 256 bits.
fn mul_div_small(target: &Target, numer: u64, denom: u64) -> Option<Target> {
    let limbs = to_limbs(target);
    // Multiply (most-significant limb first in `limbs`; carry from the least significant).
    let mut prod = [0u64; 5]; // prod[0] is the overflow limb
    let mut carry: u128 = 0;
    for i in (0..4).rev() {
        let v = (limbs[i] as u128) * (numer as u128) + carry;
        prod[i + 1] = v as u64;
        carry = v >> 64;
    }
    prod[0] = carry as u64;
    // Divide from the most significant limb.
    let mut rem: u128 = 0;
    let mut quo = [0u64; 5];
    for i in 0..5 {
        let cur = (rem << 64) | (prod[i] as u128);
        quo[i] = (cur / denom as u128) as u64;
        rem = cur % denom as u128;
    }
    if quo[0] != 0 {
        return None;
    }
    Some(from_limbs(&[quo[1], quo[2], quo[3], quo[4]]))
}

/// Per-block difficulty adjustment (EMA over signed solve times):
///
/// `new = prev * (N*T + st - T) / (N*T)`, with `st = clamp(ts - parent_ts, -10T, +10T)`.
///
/// The signed, symmetric clamp makes timestamp games telescope: the cumulative
/// adjustment depends on the endpoint timestamps, not on how they are distributed.
/// The result is capped at [`POW_LIMIT`] and is never zero.
pub fn next_target(prev: &Target, parent_timestamp: u64, timestamp: u64) -> Target {
    let t = TARGET_BLOCK_TIME_SECS as i64;
    let clamp = (SOLVETIME_CLAMP_FACTOR as i64) * t;
    let raw = if timestamp >= parent_timestamp {
        i64::try_from(timestamp - parent_timestamp).unwrap_or(i64::MAX)
    } else {
        -i64::try_from(parent_timestamp - timestamp).unwrap_or(i64::MAX)
    };
    let st = raw.clamp(-clamp, clamp);
    let denom = DIFFICULTY_EMA_WINDOW * TARGET_BLOCK_TIME_SECS;
    // denom - t + st >= 48*30 - 30 - 300 = 1110 > 0
    let numer = (denom as i64 - t + st) as u64;
    let mut out = match mul_div_small(prev, numer, denom) {
        Some(v) => v,
        None => POW_LIMIT,
    };
    if out > POW_LIMIT {
        out = POW_LIMIT;
    }
    if out == [0u8; 32] {
        out[31] = 1;
    }
    out
}

/// Median of the supplied ancestor timestamps (up to [`MTP_WINDOW`] most recent).
/// Input order is irrelevant. Returns 0 for an empty slice.
pub fn median_time_past(timestamps: &[u64]) -> u64 {
    if timestamps.is_empty() {
        return 0;
    }
    let mut v: Vec<u64> = timestamps.to_vec();
    v.sort_unstable();
    v[v.len() / 2]
}

/// Convert a 256-bit big-endian target to an `f64` approximation.
///
/// Preserves the top 53 bits of precision (the f64 mantissa) and scales by the
/// power-of-two exponent of the most significant set bit. Returns `0.0` for a
/// zero target.
///
/// Works directly on the byte array (no `u128` accumulation) so shifting by more
/// than 128 bits — which occurs for targets near `POW_LIMIT` — cannot panic.
pub fn target_to_f64(target: &Target) -> f64 {
    // Most significant set bit position (0 = LSB, 255 = MSB).
    let msb = target
        .iter()
        .enumerate()
        .find_map(|(i, &b)| {
            if b == 0 {
                None
            } else {
                Some((31 - i) * 8 + (7 - b.leading_zeros() as usize))
            }
        });
    let Some(msb) = msb else {
        return 0.0;
    };

    // Shift right so the top 53 bits become the mantissa.
    let shift = msb.saturating_sub(52);

    // Collect bits [shift, msb] (top 53 bits, or fewer if msb < 53) as an integer.
    let mut mantissa: u64 = 0;
    for bit in (shift..=msb).rev() {
        let byte_idx = 31 - bit / 8;
        let bit_in_byte = bit % 8;
        let bit_val = (target[byte_idx] >> bit_in_byte) & 1;
        mantissa = (mantissa << 1) | (bit_val as u64);
    }

    let mantissa_f = mantissa as f64;
    if shift == 0 {
        mantissa_f
    } else {
        mantissa_f * 2.0f64.powi(shift as i32)
    }
}

/// Difficulty relative to [`POW_LIMIT`]: `POW_LIMIT / target` as `f64`.
///
/// Returns `f64::INFINITY` for a zero target, which never occurs in consensus
/// because targets are never zero.
pub fn difficulty_from_target(target: &Target) -> f64 {
    let t = target_to_f64(target);
    if t == 0.0 {
        return f64::INFINITY;
    }
    target_to_f64(&POW_LIMIT) / t
}

/// Grind `header.nonce` from `start_nonce` for up to `max_iters` attempts.
/// Returns true (with `header.nonce` set) once the PoW hash meets `header.target`.
pub fn grind_nonce(header: &mut BlockHeader, start_nonce: u64, max_iters: u64) -> bool {
    let mut nonce = start_nonce;
    for _ in 0..max_iters {
        header.nonce = nonce;
        if meets_target(&header.pow_hash(), &header.target) {
            return true;
        }
        nonce = nonce.wrapping_add(1);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leading_zero_bit_targets() {
        assert_eq!(POW_LIMIT[0], 0x0F);
        assert!(POW_LIMIT[1..].iter().all(|b| *b == 0xFF));
        assert_eq!(MAINNET_GENESIS_TARGET[..2], [0x00, 0x00]);
        assert_eq!(MAINNET_GENESIS_TARGET[2], 0x01);
        assert!(MAINNET_GENESIS_TARGET[3..].iter().all(|b| *b == 0xFF));
        assert_eq!(target_with_leading_zero_bits(0), [0xFF; 32]);
        assert_eq!(target_with_leading_zero_bits(8)[0], 0x00);
        assert_eq!(target_with_leading_zero_bits(8)[1], 0xFF);
    }

    #[test]
    fn mainnet_genesis_target_expected_hashes_within_calibrated_range() {
        // target = 2^(256-z) - 1  =>  expected hashes = 2^256 / (target + 1) = 2^z.
        let zero_bits = {
            let mut z = 0u32;
            for byte in MAINNET_GENESIS_TARGET {
                if byte == 0 {
                    z += 8;
                } else {
                    z += byte.leading_zeros();
                    break;
                }
            }
            z
        };
        let expected_hashes = 1u64 << zero_bits;
        assert!((5_000_000..=10_000_000).contains(&expected_hashes), "{expected_hashes}");
        assert!(MAINNET_GENESIS_TARGET <= POW_LIMIT);
    }

    #[test]
    fn meets_target_boundary() {
        let mut target = [0u8; 32];
        target[31] = 10;
        let mut h = [0u8; 32];
        h[31] = 10;
        assert!(meets_target(&h, &target));
        h[31] = 11;
        assert!(!meets_target(&h, &target));
        h = [0u8; 32];
        h[0] = 1;
        assert!(!meets_target(&h, &target));
    }

    #[test]
    fn on_time_block_keeps_difficulty_nearly_flat() {
        let prev = MAINNET_GENESIS_TARGET;
        // st == T => numer == denom => unchanged
        assert_eq!(next_target(&prev, 1_000, 1_030), prev);
    }

    #[test]
    fn fast_block_hardens_slow_block_eases() {
        let prev = MAINNET_GENESIS_TARGET;
        let fast = next_target(&prev, 1_000, 1_001);
        let slow = next_target(&prev, 1_000, 1_300);
        assert!(fast < prev, "fast block must lower the target");
        assert!(slow > prev, "slow block must raise the target");
    }

    #[test]
    fn target_is_capped_at_pow_limit_and_never_zero() {
        assert_eq!(next_target(&POW_LIMIT, 0, 300), POW_LIMIT);
        let mut tiny = [0u8; 32];
        tiny[31] = 1;
        let t = next_target(&tiny, 1_000, 1_001);
        assert_ne!(t, [0u8; 32]);
    }

    #[test]
    fn solvetime_clamp_is_symmetric_and_signed() {
        let prev = MAINNET_GENESIS_TARGET;
        // Beyond the clamp, results saturate.
        assert_eq!(
            next_target(&prev, 1_000, 1_300),
            next_target(&prev, 1_000, 9_999)
        );
        assert_eq!(
            next_target(&prev, 10_000, 9_700),
            next_target(&prev, 10_000, 100)
        );
        // Negative intervals harden further than a 1s interval.
        assert!(next_target(&prev, 1_000, 990) < next_target(&prev, 1_000, 1_001));
    }

    #[test]
    fn timestamp_alternation_cannot_ease_difficulty() {
        // +300 then -300 (a zig-zag) must not leave the target easier than staying flat.
        let start = MAINNET_GENESIS_TARGET;
        let a = next_target(&start, 10_000, 10_300);
        let b = next_target(&a, 10_300, 10_000);
        assert!(b <= start, "zig-zag timestamps must not ease difficulty");
    }

    #[test]
    fn mul_div_overflow_falls_back_to_limit() {
        assert_eq!(mul_div_small(&[0xFF; 32], 2, 1), None);
        assert_eq!(mul_div_small(&[0xFF; 32], 1, 1), Some([0xFF; 32]));
    }

    #[test]
    fn median_time_past_cases() {
        assert_eq!(median_time_past(&[]), 0);
        assert_eq!(median_time_past(&[5]), 5);
        assert_eq!(median_time_past(&[9, 1, 5]), 5);
        assert_eq!(median_time_past(&[1, 2, 3, 4]), 3);
        assert_eq!(median_time_past(&[11, 3, 7, 1, 9, 5, 13, 2, 8, 4, 6]), 6);
    }

    #[test]
    fn target_to_f64_zero_is_zero() {
        assert_eq!(target_to_f64(&[0u8; 32]), 0.0);
    }

    #[test]
    fn target_to_f64_small_value_exact() {
        let mut t = [0u8; 32];
        t[31] = 123; // fits in u8
        assert_eq!(target_to_f64(&t), 123.0);
    }

    #[test]
    fn target_to_f64_pow_limit_near_2pow252() {
        let v = target_to_f64(&POW_LIMIT);
        let expected = 2.0f64.powi(252);
        // POW_LIMIT = 2^252 - 1; top-53-bit approximation is within one ulp.
        assert!((v - expected).abs() <= expected * 2.0f64.powi(-52));
    }

    #[test]
    fn difficulty_is_one_at_pow_limit() {
        assert_eq!(difficulty_from_target(&POW_LIMIT), 1.0);
    }

    #[test]
    fn difficulty_matches_leading_zero_bits() {
        // MAINNET_GENESIS_TARGET has 23 leading zero bits vs POW_LIMIT's 4,
        // so difficulty ≈ 2^(23-4) = 2^19 = 524,288.
        let d = difficulty_from_target(&MAINNET_GENESIS_TARGET);
        assert!((d - 524_288.0).abs() < 1.0);
    }

    #[test]
    fn difficulty_grows_as_target_shrinks() {
        let mut easy = [0u8; 32];
        easy[31] = 1;
        let mut harder = [0u8; 32];
        harder[30] = 1; // twice as large -> half the difficulty
        assert!(difficulty_from_target(&easy) > difficulty_from_target(&harder));
    }

    /// Single-core SHA3-256 PoW throughput probe used to calibrate the mainnet genesis target.
    /// Run: `cargo test --release --lib bench_pow_hashrate -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn bench_pow_hashrate() {
        let mut header = BlockHeader {
            version: 1,
            height: 1,
            prev_hash: [7u8; 32],
            merkle_root: [9u8; 32],
            timestamp: 1_800_000_000,
            target: [0u8; 32],
            nonce: 0,
        };
        let iters: u64 = 5_000_000;
        let start = std::time::Instant::now();
        assert!(!grind_nonce(&mut header, 0, iters));
        let secs = start.elapsed().as_secs_f64();
        let rate = iters as f64 / secs;
        println!("pow hashrate: {rate:.0} H/s per core");
        for bits in [22u32, 23, 24] {
            println!(
                "2^{bits} expected hashes = {:.1} s at that rate",
                (1u64 << bits) as f64 / rate
            );
        }
    }
}
