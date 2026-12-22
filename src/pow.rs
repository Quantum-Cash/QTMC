//! SHA3-256 proof-of-work primitives: 256-bit targets, per-block difficulty
//! adjustment (signed-interval EMA), median-time-past, and nonce grinding.
//!
//! All arithmetic is integer-only and deterministic. Targets are 256-bit
//! big-endian byte arrays; a block is valid when `pow_hash <= target`.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;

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
    match NonceGrinder::new(header).grind(start_nonce, max_iters) {
        Some(nonce) => {
            header.nonce = nonce;
            true
        }
        None => false,
    }
}

/// Mining-only fast path for [`BlockHeader::pow_hash`]. Block validation never uses it.
///
/// The PoW preimage is 135 bytes, one less than the 136-byte SHA3-256 rate, so each hash is
/// exactly one Keccak-f[1600] permutation of a padded block in which only the 8 nonce bytes
/// (offsets 127..135) change. The rest of the block is absorbed once, in [`Self::new`].
#[derive(Clone)]
pub struct NonceGrinder {
    header: BlockHeader,
    /// Keccak state after absorbing the padded preimage with a zero nonce.
    base: [u64; 25],
    /// Most significant 64 bits of the target: rejects almost every hash with one compare.
    target_hi: u64,
}

impl NonceGrinder {
    pub fn new(header: &BlockHeader) -> Self {
        const RATE: usize = 136;
        let mut block = Vec::with_capacity(RATE);
        block.extend_from_slice(b"QTMC_POW_V1");
        block.extend_from_slice(&header.version.to_le_bytes());
        block.extend_from_slice(&header.height.to_le_bytes());
        block.extend_from_slice(&header.prev_hash);
        block.extend_from_slice(&header.merkle_root);
        block.extend_from_slice(&header.timestamp.to_le_bytes());
        block.extend_from_slice(&header.target);
        block.extend_from_slice(&[0u8; 8]);
        // SHA3 domain bits (0x06) and the final padding bit (0x80) share the last byte.
        block.push(0x86);
        assert_eq!(block.len(), RATE, "PoW preimage must fill exactly one SHA3-256 block");

        let mut base = [0u64; 25];
        for (lane, bytes) in base.iter_mut().zip(block.chunks_exact(8)) {
            let mut b = [0u8; 8];
            b.copy_from_slice(bytes);
            *lane = u64::from_le_bytes(b);
        }
        let mut hi = [0u8; 8];
        hi.copy_from_slice(&header.target[..8]);
        Self { header: header.clone(), base, target_hi: u64::from_be_bytes(hi) }
    }

    /// Keccak state after the permutation; the first four lanes are the PoW hash.
    #[inline(always)]
    fn permuted(&self, nonce: u64) -> [u64; 25] {
        let mut state = self.base;
        // Byte 127 ends lane 15; bytes 128..135 are the low seven bytes of lane 16.
        state[15] ^= nonce << 56;
        state[16] ^= nonce >> 8;
        keccak::f1600(&mut state);
        state
    }

    /// PoW hash for `nonce`; equal to [`BlockHeader::pow_hash`] with that nonce.
    pub fn hash(&self, nonce: u64) -> [u8; 32] {
        let state = self.permuted(nonce);
        let mut out = [0u8; 32];
        for (bytes, lane) in out.chunks_exact_mut(8).zip(state) {
            bytes.copy_from_slice(&lane.to_le_bytes());
        }
        out
    }

    /// First nonce in `start_nonce..start_nonce + max_iters` (wrapping) that meets the target.
    /// A hit is confirmed with the consensus hash before it is returned.
    pub fn grind(&self, start_nonce: u64, max_iters: u64) -> Option<u64> {
        let mut nonce = start_nonce;
        for _ in 0..max_iters {
            if self.permuted(nonce)[0].swap_bytes() <= self.target_hi {
                let mut header = self.header.clone();
                header.nonce = nonce;
                if meets_target(&header.pow_hash(), &header.target) {
                    return Some(nonce);
                }
            }
            nonce = nonce.wrapping_add(1);
        }
        None
    }
}

/// Search nonces from 0 on `threads` threads (the calling thread is one of them) until one
/// meets the target or `should_stop` returns `Ok(true)` or an error.
///
/// Threads take disjoint chunks of `chunk` nonces from a shared counter, so no nonce is tried
/// twice. Only the calling thread runs `should_stop`, once after each of its chunks; the others
/// stop at the end of their current chunk. All threads have ended when this returns. `hashes`
/// is increased by the number of hashes tried.
pub fn grind_parallel<E>(
    header: &BlockHeader,
    threads: usize,
    chunk: u64,
    hashes: &AtomicU64,
    mut should_stop: impl FnMut() -> Result<bool, E>,
) -> Result<Option<u64>, E> {
    let grinder = NonceGrinder::new(header);
    let next_chunk = AtomicU64::new(0);
    let done = AtomicBool::new(false);
    let winner: OnceLock<u64> = OnceLock::new();

    // Tries one chunk. Returns false once the search is over.
    let work = || {
        if done.load(Ordering::Relaxed) {
            return false;
        }
        let start = next_chunk.fetch_add(1, Ordering::Relaxed).wrapping_mul(chunk);
        let found = grinder.grind(start, chunk);
        let tried = found.map_or(chunk, |nonce| nonce.wrapping_sub(start) + 1);
        hashes.fetch_add(tried, Ordering::Relaxed);
        if let Some(nonce) = found {
            // If two threads win at once, either nonce is valid; keep the first.
            let _ = winner.set(nonce);
            done.store(true, Ordering::Relaxed);
        }
        found.is_none()
    };

    let outcome = std::thread::scope(|scope| {
        for i in 1..threads {
            let spawned = std::thread::Builder::new()
                .name(format!("miner-{i}"))
                .spawn_scoped(scope, || while work() {});
            if let Err(err) = spawned {
                // Out of threads: keep mining with the ones that did start.
                eprintln!("miner: could not start thread {i}: {err}");
                break;
            }
        }
        let outcome = loop {
            if !work() {
                break Ok(());
            }
            match should_stop() {
                Ok(false) => {}
                Ok(true) => break Ok(()),
                Err(err) => break Err(err),
            }
        };
        done.store(true, Ordering::Relaxed);
        outcome
    });
    outcome.map(|()| winner.get().copied())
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

    /// A header whose fields all differ per `seed`, so a misplaced preimage byte shows up.
    fn varied_header(seed: u8, target: Target) -> BlockHeader {
        let bytes = |start: u8| std::array::from_fn(|i| start.wrapping_add((i as u8).wrapping_mul(37)));
        BlockHeader {
            version: 0x0403_0201 ^ u32::from(seed),
            height: 0x1122_3344_5566_7788 ^ u64::from(seed),
            prev_hash: bytes(seed),
            merkle_root: bytes(seed.wrapping_add(101)),
            timestamp: 1_800_000_000 + u64::from(seed),
            target,
            nonce: 0,
        }
    }

    #[test]
    fn grinder_hash_equals_consensus_pow_hash() {
        for seed in 0..64u8 {
            let mut header = varied_header(seed, target_with_leading_zero_bits(u32::from(seed)));
            // The nonce already in the header must not matter.
            header.nonce = u64::from(seed) << 40;
            let grinder = NonceGrinder::new(&header);
            let mut nonces = vec![0, 1, 0xFF, 0x100, 0x0102_0304_0506_0708, u64::MAX - 1, u64::MAX];
            nonces.extend((0..64).map(|bit| 1u64 << bit));
            for nonce in nonces {
                header.nonce = nonce;
                assert_eq!(grinder.hash(nonce), header.pow_hash(), "seed {seed} nonce {nonce:#x}");
            }
        }
    }

    #[test]
    fn grinder_finds_the_same_first_nonce_as_a_plain_search() {
        // Includes targets with all of their first 64 bits set or clear around the fast compare.
        let mut exact_hi = [0u8; 32];
        exact_hi[1] = 0x40;
        for target in [POW_LIMIT, target_with_leading_zero_bits(10), exact_hi] {
            for seed in 0..8u8 {
                let mut header = varied_header(seed, target);
                let expected = (0u64..)
                    .find(|n| {
                        header.nonce = *n;
                        meets_target(&header.pow_hash(), &target)
                    })
                    .expect("easy target");
                let grinder = NonceGrinder::new(&header);
                assert_eq!(grinder.grind(0, expected + 1), Some(expected));
                assert_eq!(grinder.grind(0, expected), None, "limit is exclusive");
                assert!(grind_nonce(&mut header, 0, expected + 1));
                assert_eq!(header.nonce, expected);
            }
        }
    }

    #[test]
    fn grinder_rejects_a_hash_that_only_matches_in_the_first_64_bits() {
        // Easy target, then raise the fast filter so every hash passes it: the full 256-bit
        // consensus check must still decide.
        let mut header = varied_header(3, target_with_leading_zero_bits(10));
        let mut grinder = NonceGrinder::new(&header);
        grinder.target_hi = u64::MAX;
        let nonce = grinder.grind(0, 1_000_000).expect("found");
        assert_eq!(Some(nonce), NonceGrinder::new(&header).grind(0, 1_000_000));
        header.nonce = nonce;
        assert!(meets_target(&header.pow_hash(), &header.target));
    }

    #[test]
    fn parallel_grind_finds_a_valid_nonce_on_any_thread_count() {
        for threads in [1usize, 2, 3, 8, 32] {
            for seed in 0..10u8 {
                let mut header = varied_header(seed, target_with_leading_zero_bits(12));
                let hashes = AtomicU64::new(0);
                let nonce = grind_parallel(&header, threads, 100, &hashes, || Ok::<_, ()>(false))
                    .expect("no error")
                    .expect("found");
                header.nonce = nonce;
                assert!(meets_target(&header.pow_hash(), &header.target));
                if threads == 1 {
                    // One thread searches in order, so it returns the first nonce and counts
                    // exactly the hashes up to it.
                    assert_eq!(NonceGrinder::new(&header).grind(0, u64::MAX), Some(nonce));
                    assert_eq!(hashes.load(Ordering::Relaxed), nonce + 1);
                }
            }
        }
    }

    #[test]
    fn parallel_grind_stops_when_asked_and_counts_every_hash() {
        let header = varied_header(1, [0u8; 32]); // no hash can meet this target
        for threads in [1usize, 4] {
            let hashes = AtomicU64::new(0);
            let mut checks = 0u64;
            let found = grind_parallel(&header, threads, 50, &hashes, || {
                checks += 1;
                Ok::<_, ()>(checks == 5)
            });
            assert_eq!(found, Ok(None));
            assert_eq!(checks, 5, "checked once per chunk of the calling thread");
            let tried = hashes.load(Ordering::Relaxed);
            assert!(tried >= 5 * 50 && tried % 50 == 0, "whole chunks only, got {tried}");
            if threads == 1 {
                assert_eq!(tried, 5 * 50);
            }
            // An error from the check ends the search on every thread and is returned.
            assert_eq!(grind_parallel(&header, threads, 50, &hashes, || Err("tip")), Err("tip"));
        }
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
        // Whole-machine rate per thread count, about 2 s each.
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
        for threads in 1..=cpus {
            let hashes = AtomicU64::new(0);
            let start = std::time::Instant::now();
            let found = grind_parallel(&header, threads, 20_000, &hashes, || {
                Ok::<_, ()>(start.elapsed().as_secs() >= 2)
            });
            assert_eq!(found, Ok(None));
            let mhs = hashes.load(Ordering::Relaxed) as f64 / start.elapsed().as_secs_f64() / 1e6;
            println!("{threads} thread(s): {mhs:.2} MH/s");
        }
        for bits in [22u32, 23, 24] {
            println!(
                "2^{bits} expected hashes = {:.1} s at that rate",
                (1u64 << bits) as f64 / rate
            );
        }
    }
}
