#![forbid(unsafe_code)]

//! Address book for peer discovery: which nodes we know of, when they last answered and
//! when to try them again. Pure bookkeeping (no sockets), so every rule is unit-tested.
//!
//! Rules:
//!   - Only public, routable addresses on ports >= 1024 are kept (devnet also allows local ones).
//!   - An address is shared with other nodes only after THIS node completed a handshake with it.
//!   - Unanswered addresses are retried with growing delays and then forgotten.
//!   - All sizes are bounded, so a hostile peer can't grow the book without limit.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Most addresses in one `Addr` message.
pub const MAX_ADDRS_PER_MESSAGE: usize = 100;
/// Most addresses that have answered us (kept on disk).
const MAX_VERIFIED: usize = 500;
/// Most addresses that have not answered us yet (memory only).
const MAX_UNVERIFIED: usize = 500;
/// Most addresses (ports) kept for one IP.
const MAX_PER_IP: usize = 4;
/// Lower ports belong to other services; never let a peer point us at them.
const MIN_PORT: u16 = 1024;
/// Only addresses that answered within this time are shared.
const SHARE_MAX_AGE_SECS: u64 = 3 * 3600;
/// An address that answered is checked again after this time.
const RECHECK_SECS: u64 = 3600;
/// First retry delay after a failure; doubles up to [`RETRY_MAX_SECS`].
const RETRY_INITIAL_SECS: u64 = 600;
const RETRY_MAX_SECS: u64 = 6 * 3600;
/// Failures in a row before an address is forgotten.
const MAX_FAILS_UNVERIFIED: u32 = 3;
const MAX_FAILS_VERIFIED: u32 = 8;
/// Upper bound on the saved file we are willing to read.
const MAX_FILE_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Copy, Default)]
struct Entry {
    /// Unix seconds of the last completed handshake (0 = never).
    last_success: u64,
    fails: u32,
    /// Do not dial before this time.
    next_try: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedPeer {
    addr: SocketAddr,
    last_success: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedPeers {
    peers: Vec<SavedPeer>,
}

/// Known node addresses.
#[derive(Debug, Default)]
pub struct AddrBook {
    entries: HashMap<SocketAddr, Entry>,
    /// Addresses that turned out to be this node.
    own: HashSet<SocketAddr>,
    allow_local: bool,
    dirty: bool,
}

/// Drop the IPv4-mapped form (and IPv6 scope/flow data), so one node has one key.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// `true` for addresses reachable over the public internet.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224 // multicast, reserved, broadcast
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))) // benchmarking
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Global unicast is 2000::/3; leave out documentation, Teredo and 6to4 (they embed IPv4).
    (s[0] & 0xe000) == 0x2000
        && !(s[0] == 0x2001 && (s[1] == 0x0db8 || s[1] == 0))
        && s[0] != 0x2002
}

/// Network group (IPv4 /16, IPv6 /32). Discovered connections use different groups, so one
/// hosting account can't easily hold all of them.
pub fn net_group(ip: IpAddr) -> [u8; 5] {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            [4, o[0], o[1], 0, 0]
        }
        IpAddr::V6(ip) => {
            let o = ip.octets();
            [6, o[0], o[1], o[2], o[3]]
        }
    }
}

/// Random number below `n` (`n > 0`). Falls back to 0 if the OS has no randomness.
fn random_below(n: usize) -> usize {
    (random_u64() % n as u64) as usize
}

pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    u64::from_le_bytes(b)
}

impl AddrBook {
    /// `allow_local` accepts loopback/private addresses (devnet only).
    pub fn new(allow_local: bool) -> Self {
        Self { allow_local, ..Self::default() }
    }

    fn acceptable(&self, addr: &SocketAddr) -> bool {
        addr.port() >= MIN_PORT
            && !self.own.contains(addr)
            && (self.allow_local || is_public_ip(addr.ip()))
    }

    /// Learn an address nobody has verified for us yet. Returns `true` if it is new.
    pub fn add(&mut self, addr: SocketAddr) -> bool {
        let addr = canonical(addr);
        if !self.acceptable(&addr) || self.entries.contains_key(&addr) {
            return false;
        }
        let same_ip: Vec<SocketAddr> =
            self.entries.keys().filter(|a| a.ip() == addr.ip()).copied().collect();
        if same_ip.len() >= MAX_PER_IP && !self.evict_unverified(&same_ip) {
            return false;
        }
        let unverified: Vec<SocketAddr> = self
            .entries
            .iter()
            .filter(|(_, e)| e.last_success == 0)
            .map(|(a, _)| *a)
            .collect();
        if unverified.len() >= MAX_UNVERIFIED {
            self.evict_unverified(&unverified);
        }
        self.entries.insert(addr, Entry::default());
        true
    }

    /// Remove one random never-verified address out of `from`.
    fn evict_unverified(&mut self, from: &[SocketAddr]) -> bool {
        let candidates: Vec<&SocketAddr> = from
            .iter()
            .filter(|a| self.entries.get(*a).is_some_and(|e| e.last_success == 0))
            .collect();
        if candidates.is_empty() {
            return false;
        }
        let victim = *candidates[random_below(candidates.len())];
        self.entries.remove(&victim).is_some()
    }

    /// We completed a handshake with `addr` as the dialer.
    pub fn mark_good(&mut self, addr: SocketAddr, now: u64) {
        let addr = canonical(addr);
        if !self.acceptable(&addr) {
            return;
        }
        let already = self.entries.get(&addr).is_some_and(|e| e.last_success > 0);
        if !already && self.verified_count() >= MAX_VERIFIED {
            let oldest = self
                .entries
                .iter()
                .filter(|(_, e)| e.last_success > 0)
                .min_by_key(|(_, e)| e.last_success)
                .map(|(a, _)| *a);
            if let Some(oldest) = oldest {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(addr, Entry { last_success: now.max(1), fails: 0, next_try: 0 });
        self.dirty = true;
    }

    /// `addr` did not answer (or is not a usable node): retry later, then forget it.
    pub fn mark_failed(&mut self, addr: SocketAddr, now: u64) {
        let addr = canonical(addr);
        let Some(e) = self.entries.get_mut(&addr) else { return };
        e.fails += 1;
        let max = if e.last_success > 0 { MAX_FAILS_VERIFIED } else { MAX_FAILS_UNVERIFIED };
        if e.fails >= max {
            self.dirty |= e.last_success > 0;
            self.entries.remove(&addr);
            return;
        }
        let delay = (RETRY_INITIAL_SECS << (e.fails - 1).min(16)).min(RETRY_MAX_SECS);
        e.next_try = now.saturating_add(delay);
    }

    /// `addr` is this node: never dial, store or share it.
    pub fn mark_own(&mut self, addr: SocketAddr) {
        let addr = canonical(addr);
        self.dirty |= self.entries.remove(&addr).is_some();
        // Only addresses we dialed ourselves get here; the bound is a safety net.
        if self.own.len() < MAX_UNVERIFIED {
            self.own.insert(addr);
        }
    }

    /// Forget `addr` (e.g. the node there does not want to be listed).
    pub fn forget(&mut self, addr: SocketAddr) {
        self.dirty |= self.entries.remove(&canonical(addr)).is_some();
    }

    /// Up to [`MAX_ADDRS_PER_MESSAGE`] random addresses that answered us recently,
    /// leaving out `requester`'s own.
    pub fn share(&self, requester: IpAddr, now: u64) -> Vec<SocketAddr> {
        let requester = requester.to_canonical();
        let mut list: Vec<SocketAddr> = self
            .entries
            .iter()
            .filter(|(a, e)| {
                e.last_success > 0
                    && now.saturating_sub(e.last_success) <= SHARE_MAX_AGE_SECS
                    && (self.allow_local || a.ip() != requester)
            })
            .map(|(a, _)| *a)
            .collect();
        // Partial Fisher-Yates shuffle.
        let n = list.len().min(MAX_ADDRS_PER_MESSAGE);
        for i in 0..n {
            let j = i + random_below(list.len() - i);
            list.swap(i, j);
        }
        list.truncate(n);
        list
    }

    /// Pick an address to open a lasting connection to: one that answered us before if
    /// possible, otherwise a random new one. `skip` rules out connected/banned addresses.
    pub fn pick_to_connect(&self, now: u64, skip: impl Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        self.pick(now, |a, _| !skip(a))
    }

    /// Pick an address that is due for a check (new, or last seen over an hour ago).
    pub fn pick_to_check(&self, now: u64, skip: impl Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        self.pick(now, |a, e| now.saturating_sub(e.last_success) >= RECHECK_SECS && !skip(a))
    }

    fn pick(&self, now: u64, want: impl Fn(&SocketAddr, &Entry) -> bool) -> Option<SocketAddr> {
        let due: Vec<(&SocketAddr, &Entry)> =
            self.entries.iter().filter(|(a, e)| e.next_try <= now && want(a, e)).collect();
        // Best class first: answered before, then fewest failures; random within the class.
        let best = due.iter().map(|(_, e)| (e.last_success == 0, e.fails)).min()?;
        let best: Vec<&SocketAddr> = due
            .iter()
            .filter(|(_, e)| (e.last_success == 0, e.fails) == best)
            .map(|(a, _)| *a)
            .collect();
        Some(*best[random_below(best.len())])
    }

    pub fn verified_count(&self) -> usize {
        self.entries.values().filter(|e| e.last_success > 0).count()
    }

    #[cfg(test)]
    pub fn contains(&self, addr: &SocketAddr) -> bool {
        self.entries.contains_key(addr)
    }

    /// Load addresses saved by an earlier run. A missing or damaged file is not an error
    /// for the caller: the node just starts with an empty book.
    pub fn load(&mut self, path: &Path, now: u64) -> Result<usize, String> {
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.to_string()),
        };
        let mut body = Vec::new();
        file.take(MAX_FILE_BYTES).read_to_end(&mut body).map_err(|e| e.to_string())?;
        let saved: SavedPeers = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        let mut loaded = 0;
        for p in saved.peers.into_iter().take(MAX_VERIFIED) {
            let addr = canonical(p.addr);
            if self.acceptable(&addr) {
                // A clock that was wrong earlier must not make an address look fresh forever.
                let last_success = p.last_success.clamp(1, now.max(1));
                self.entries.insert(addr, Entry { last_success, fails: 0, next_try: 0 });
                loaded += 1;
            }
        }
        Ok(loaded)
    }

    /// The file contents to save if something changed since the last call.
    pub fn take_unsaved(&mut self) -> Option<Vec<u8>> {
        if !std::mem::take(&mut self.dirty) {
            return None;
        }
        let peers = self
            .entries
            .iter()
            .filter(|(_, e)| e.last_success > 0)
            .map(|(a, e)| SavedPeer { addr: *a, last_success: e.last_success })
            .collect();
        serde_json::to_vec(&SavedPeers { peers }).ok()
    }
}

/// Write via a temporary file, so a crash can't leave a half-written list.
pub fn write_file(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn a(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn only_public_addresses_on_high_ports_are_kept() {
        let mut book = AddrBook::new(false);
        for bad in [
            "127.0.0.1:9333", "10.0.0.5:9333", "192.168.1.2:9333", "172.17.0.1:9333",
            "169.254.1.1:9333", "100.64.0.1:9333", "0.0.0.0:9333", "255.255.255.255:9333",
            "224.0.0.1:9333", "203.0.113.10:9333", "198.18.0.1:9333", "8.8.8.8:0", "8.8.8.8:25",
            "8.8.8.8:1023", "[::1]:9333", "[fe80::1]:9333", "[fd00::1]:9333",
            "[::ffff:10.0.0.1]:9333", "[2001:db8::1]:9333", "[2002:a00:1::]:9333", "[::]:9333",
        ] {
            assert!(!book.add(a(bad)), "{bad} must be refused");
            book.mark_good(a(bad), NOW);
            assert_eq!(book.verified_count(), 0, "{bad} must be refused");
        }
        assert!(book.add(a("8.8.8.8:1024")));
        assert!(book.add(a("[2a01:4f8::1]:9333")));
        // The IPv4-mapped form is the same node.
        assert!(!book.add(a("[::ffff:8.8.8.8]:1024")));
        assert!(AddrBook::new(true).add(a("127.0.0.1:9333")));
    }

    #[test]
    fn only_recently_verified_addresses_are_shared() {
        let mut book = AddrBook::new(false);
        book.add(a("8.0.0.1:9333"));
        book.mark_good(a("9.0.0.1:9333"), NOW);
        let me = a("1.1.1.1:1").ip();
        assert_eq!(book.share(me, NOW + SHARE_MAX_AGE_SECS), vec![a("9.0.0.1:9333")]);
        assert!(book.share(me, NOW + SHARE_MAX_AGE_SECS + 1).is_empty());
        assert!(book.share(a("9.0.0.1:5").ip(), NOW).is_empty(), "not back to its owner");
    }

    #[test]
    fn share_is_capped_and_has_no_duplicates() {
        let mut book = AddrBook::new(false);
        for i in 0..250u32 {
            book.mark_good(SocketAddr::new(Ipv4Addr::from(0x0900_0000 + i).into(), 9333), NOW);
        }
        let list = book.share(a("1.1.1.1:1").ip(), NOW);
        assert_eq!(list.len(), MAX_ADDRS_PER_MESSAGE);
        assert_eq!(list.iter().collect::<HashSet<_>>().len(), MAX_ADDRS_PER_MESSAGE);
    }

    #[test]
    fn book_is_bounded_and_floods_cannot_push_out_verified_nodes() {
        let mut book = AddrBook::new(false);
        book.mark_good(a("9.0.0.1:9333"), NOW);
        for i in 0..5_000u32 {
            book.add(SocketAddr::new(Ipv4Addr::from(0x0800_0000 + i).into(), 9333));
        }
        assert_eq!(book.entries.len(), MAX_UNVERIFIED + 1);
        assert!(book.contains(&a("9.0.0.1:9333")));
        for i in 0..600u32 {
            let ip = Ipv4Addr::from(0x0B00_0000 + i);
            book.mark_good(SocketAddr::new(ip.into(), 9333), NOW + 1 + u64::from(i));
        }
        assert_eq!(book.verified_count(), MAX_VERIFIED);
        assert!(!book.contains(&a("9.0.0.1:9333")), "the oldest goes first");
    }

    #[test]
    fn one_ip_has_few_entries_and_bogus_ports_cannot_block_the_real_one() {
        let mut book = AddrBook::new(false);
        for port in 2000..2100 {
            book.add(SocketAddr::new(a("8.8.8.8:1").ip(), port));
        }
        assert_eq!(book.entries.len(), MAX_PER_IP);
        assert!(book.add(a("8.8.8.8:9333")));
        assert_eq!(book.entries.len(), MAX_PER_IP);
    }

    #[test]
    fn failures_back_off_and_then_forget() {
        let mut book = AddrBook::new(false);
        let x = a("8.8.8.8:9333");
        book.add(x);
        assert_eq!(book.pick_to_check(NOW, |_| false), Some(x));
        book.mark_failed(x, NOW);
        assert_eq!(book.pick_to_check(NOW + RETRY_INITIAL_SECS - 1, |_| false), None);
        assert_eq!(book.pick_to_check(NOW + RETRY_INITIAL_SECS, |_| false), Some(x));
        book.mark_failed(x, NOW);
        assert_eq!(book.pick_to_connect(NOW + 2 * RETRY_INITIAL_SECS - 1, |_| false), None);
        book.mark_failed(x, NOW);
        assert!(!book.contains(&x));
        // A node that answered before gets more chances.
        book.mark_good(x, NOW);
        for _ in 0..MAX_FAILS_VERIFIED - 1 {
            book.mark_failed(x, NOW);
            assert!(book.contains(&x));
        }
        assert!(book.pick_to_connect(NOW + RETRY_MAX_SECS, |_| false).is_some());
        book.mark_failed(x, NOW);
        assert!(!book.contains(&x));
        book.mark_failed(x, NOW); // unknown address: no effect
    }

    #[test]
    fn verified_nodes_are_preferred_and_rechecked_hourly() {
        let mut book = AddrBook::new(false);
        book.add(a("8.0.0.1:9333"));
        book.mark_good(a("9.0.0.1:9333"), NOW);
        assert_eq!(book.pick_to_connect(NOW, |_| false), Some(a("9.0.0.1:9333")));
        assert_eq!(book.pick_to_connect(NOW, |x| x.port() == 9333), None);
        assert_eq!(book.pick_to_check(NOW, |_| false), Some(a("8.0.0.1:9333")));
        assert_eq!(book.pick_to_check(NOW + RECHECK_SECS, |_| false), Some(a("9.0.0.1:9333")));
    }

    #[test]
    fn own_address_is_never_kept() {
        let mut book = AddrBook::new(false);
        let me = a("8.8.8.8:9333");
        book.mark_good(me, NOW);
        book.mark_own(me);
        assert!(!book.contains(&me));
        assert!(!book.add(me));
        book.mark_good(me, NOW);
        assert!(!book.contains(&me));
    }

    #[test]
    fn save_and_load_round_trip_and_damaged_files_are_harmless() {
        let dir = std::env::temp_dir().join(format!("qtmc_book_{}_{}", std::process::id(), random_u64()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("peers.json");
        let mut book = AddrBook::new(false);
        assert_eq!(book.load(&path, NOW), Ok(0), "missing file is fine");
        assert!(book.take_unsaved().is_none());
        book.add(a("8.0.0.1:9333"));
        book.mark_good(a("9.0.0.1:9333"), NOW + 999);
        write_file(&path, &book.take_unsaved().unwrap()).unwrap();
        assert!(book.take_unsaved().is_none(), "nothing new to save");

        let mut again = AddrBook::new(false);
        assert_eq!(again.load(&path, NOW), Ok(1), "only verified addresses are saved");
        assert_eq!(again.entries[&a("9.0.0.1:9333")].last_success, NOW, "future time is clamped");

        for junk in ["", "{", "[]", r#"{"peers":[{"addr":"nonsense","last_success":1}]}"#] {
            std::fs::write(&path, junk).unwrap();
            assert!(AddrBook::new(false).load(&path, NOW).is_err());
        }
        std::fs::write(&path, r#"{"peers":[{"addr":"10.0.0.1:9333","last_success":1}]}"#).unwrap();
        assert_eq!(AddrBook::new(false).load(&path, NOW), Ok(0), "private address in the file");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
