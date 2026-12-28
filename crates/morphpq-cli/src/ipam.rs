//! RAM-only IPv4 / IPv6 IPAM pool and reverse destination-IP -> session routing table.
//!
//! Strictly volatile (in-memory only, zero disk persistence, zero logging):
//! - Default IPv4 pool: `10.66.0.0/16` (server `.0.1`, clients `.0.2 .. .255.254`).
//! - Default IPv6 pool: `fd70::/64` (server `::1`, clients `::2 ..`).
//! - Allocates unique `(Ipv4Addr, Ipv6Addr)` pairs per active tunnel session and immediately
//!   returns addresses to the free pool when a session disconnects or is evicted.

use core::fmt;
use rand_core::{OsRng, RngCore};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

pub const DEFAULT_IPV4_CIDR: &str = "10.66.0.0/16";
pub const DEFAULT_IPV6_CIDR: &str = "fd70::/64";
/// Default quarantine duration before a released IPAM lease may be reassigned (`120s`, `AUD-19`),
/// preventing stale conntrack/NAT cross-session leakage to a subsequent client.
pub const DEFAULT_LEASE_QUARANTINE: Duration = Duration::from_secs(120);

/// Errors returned during CIDR parsing or RAM IPAM allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpamError {
    InvalidCidr(String),
    PoolExhausted,
    SessionAlreadyAllocated(u64),
}

impl fmt::Display for IpamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCidr(detail) => write!(f, "invalid CIDR: {detail}"),
            Self::PoolExhausted => write!(f, "RAM IPAM address pool exhausted"),
            Self::SessionAlreadyAllocated(sid) => {
                write!(f, "session {sid} already holds an IPAM lease")
            }
        }
    }
}

impl std::error::Error for IpamError {}

/// Validated IPv4 CIDR block (`prefix_len` in `8..=30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    pub network: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn parse(raw: &str) -> Result<Self, IpamError> {
        let (addr_str, prefix_str) = raw
            .trim()
            .split_once('/')
            .ok_or_else(|| IpamError::InvalidCidr(format!("missing '/' in IPv4 CIDR '{raw}'")))?;
        let ip: Ipv4Addr = addr_str
            .parse()
            .map_err(|e| IpamError::InvalidCidr(format!("bad IPv4 address '{addr_str}': {e}")))?;
        let prefix_len: u8 = prefix_str.parse().map_err(|e| {
            IpamError::InvalidCidr(format!("bad IPv4 prefix '{prefix_str}': {e}"))
        })?;
        if !(8..=30).contains(&prefix_len) {
            return Err(IpamError::InvalidCidr(format!(
                "IPv4 prefix /{prefix_len} out of supported range /8../30"
            )));
        }
        let mask = !0u32 << (32 - u32::from(prefix_len));
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub fn server_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network).wrapping_add(1))
    }

    /// Number of assignable client host addresses (excludes network `.0`, server `.1`, and broadcast).
    pub fn client_capacity(&self) -> u32 {
        let host_bits = 32 - u32::from(self.prefix_len);
        let total_addrs: u64 = 1u64 << host_bits;
        // Reserve network (0), server (1), and broadcast (total - 1).
        total_addrs.saturating_sub(3).min(u64::from(u32::MAX)) as u32
    }

    /// Map a 0-based client index into `network + 2 + index`.
    pub fn client_addr(&self, client_index: u32) -> Option<Ipv4Addr> {
        if client_index >= self.client_capacity() {
            return None;
        }
        let offset = client_index.checked_add(2)?;
        Some(Ipv4Addr::from(u32::from(self.network).wrapping_add(offset)))
    }

    /// Return `true` if `ip` belongs to this IPv4 CIDR block.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = !0u32 << (32 - u32::from(self.prefix_len));
        (u32::from(ip) & mask) == u32::from(self.network)
    }
}

/// Validated IPv6 CIDR block (`prefix_len` in `32..=120`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Cidr {
    pub network: Ipv6Addr,
    pub prefix_len: u8,
}

impl Ipv6Cidr {
    pub fn parse(raw: &str) -> Result<Self, IpamError> {
        let (addr_str, prefix_str) = raw
            .trim()
            .split_once('/')
            .ok_or_else(|| IpamError::InvalidCidr(format!("missing '/' in IPv6 CIDR '{raw}'")))?;
        let ip: Ipv6Addr = addr_str
            .parse()
            .map_err(|e| IpamError::InvalidCidr(format!("bad IPv6 address '{addr_str}': {e}")))?;
        let prefix_len: u8 = prefix_str.parse().map_err(|e| {
            IpamError::InvalidCidr(format!("bad IPv6 prefix '{prefix_str}': {e}"))
        })?;
        if !(32..=120).contains(&prefix_len) {
            return Err(IpamError::InvalidCidr(format!(
                "IPv6 prefix /{prefix_len} out of supported range /32../120"
            )));
        }
        let host_bits = 128 - u32::from(prefix_len);
        let mask = !0u128 << host_bits;
        let network = Ipv6Addr::from(u128::from(ip) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub fn server_addr(&self) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.network) | 1u128)
    }

    /// Number of assignable client host addresses (capped at `u32::MAX`).
    pub fn client_capacity(&self) -> u32 {
        let host_bits = 128 - u32::from(self.prefix_len);
        if host_bits >= 32 {
            u32::MAX
        } else {
            let total = 1u64 << host_bits;
            total.saturating_sub(2).min(u64::from(u32::MAX)) as u32
        }
    }

    /// Map a 0-based client index into `network + 2 + index`.
    pub fn client_addr(&self, client_index: u32) -> Option<Ipv6Addr> {
        if client_index >= self.client_capacity() {
            return None;
        }
        let offset = u128::from(client_index) + 2;
        Some(Ipv6Addr::from(u128::from(self.network).wrapping_add(offset)))
    }

    /// Return `true` if `ip` belongs to this IPv6 CIDR block.
    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        let host_bits = 128 - u32::from(self.prefix_len);
        let mask = !0u128 << host_bits;
        (u128::from(ip) & mask) == u128::from(self.network)
    }
}

/// Configuration for the RAM-only dual-stack IPAM pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpamConfig {
    pub v4_cidr: Ipv4Cidr,
    pub v6_cidr: Ipv6Cidr,
}

impl Default for IpamConfig {
    fn default() -> Self {
        Self {
            v4_cidr: Ipv4Cidr {
                network: Ipv4Addr::new(10, 66, 0, 0),
                prefix_len: 16,
            },
            v6_cidr: Ipv6Cidr {
                network: Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 0),
                prefix_len: 64,
            },
        }
    }
}

impl IpamConfig {
    pub fn from_cidrs(v4_raw: &str, v6_raw: &str) -> Result<Self, IpamError> {
        Ok(Self {
            v4_cidr: Ipv4Cidr::parse(v4_raw)?,
            v6_cidr: Ipv6Cidr::parse(v6_raw)?,
        })
    }
}

/// Assigned dual-stack tunnel IP lease for a single active MorphPQ session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpLease {
    pub ipv4: Ipv4Addr,
    pub ipv6: Ipv6Addr,
}

/// Volatile RAM-only dual-stack IPAM pool with O(1) reverse routing (`dst_ip -> session_id`)
/// and post-release lease quarantine (`DEFAULT_LEASE_QUARANTINE = 120s`, `AUD-19`).
pub struct IpamPool {
    config: IpamConfig,
    capacity: u32,
    next_index: u32,
    perm_key: Option<[u8; 16]>,
    quarantine: Duration,
    free_unconfirmed: VecDeque<u32>,
    quarantine_queue: VecDeque<(u32, Instant)>,
    session_to_lease: HashMap<u64, (u32, IpLease)>,
    v4_to_session: HashMap<Ipv4Addr, u64>,
    v6_to_session: HashMap<Ipv6Addr, u64>,
}

impl IpamPool {
    pub fn new(config: IpamConfig) -> Self {
        let capacity = config
            .v4_cidr
            .client_capacity()
            .min(config.v6_cidr.client_capacity());
        Self {
            config,
            capacity,
            next_index: 0,
            perm_key: None,
            quarantine: DEFAULT_LEASE_QUARANTINE,
            free_unconfirmed: VecDeque::new(),
            quarantine_queue: VecDeque::new(),
            session_to_lease: HashMap::new(),
            v4_to_session: HashMap::new(),
            v6_to_session: HashMap::new(),
        }
    }

    /// Construct a production RAM-only IPAM pool whose fresh client addresses are allocated via a
    /// CSPRNG-keyed 4-round cycle-walking Feistel bijection (`O(1)` memory, zero sequential IP
    /// enumeration leak across concurrent VPN clients, `P1-06`).
    pub fn new_randomized(config: IpamConfig) -> Self {
        let mut key = [0u8; 16];
        OsRng.fill_bytes(&mut key);
        Self::new(config).with_permutation_key(key)
    }

    pub fn with_permutation_key(mut self, key: [u8; 16]) -> Self {
        self.perm_key = Some(key);
        self
    }

    fn permute_index(&self, linear_idx: u32) -> u32 {
        let Some(key) = self.perm_key else {
            return linear_idx;
        };
        if self.capacity <= 1 || linear_idx >= self.capacity {
            return linear_idx;
        }
        let bits = (32 - (self.capacity - 1).leading_zeros()).max(2);
        let half_lo = bits / 2;
        let half_hi = bits - half_lo;
        let mask_lo = (1u32 << half_lo) - 1;
        let mask_hi = (1u32 << half_hi) - 1;

        let mut x = linear_idx;
        loop {
            let mut left = x & mask_lo;
            let mut right = (x >> half_lo) & mask_hi;
            for round in 0u8..4 {
                let mut h = blake3::Hasher::new();
                h.update(&key);
                h.update(&[round]);
                h.update(&right.to_le_bytes());
                let digest = h.finalize();
                let f = u32::from_le_bytes([
                    digest.as_bytes()[0],
                    digest.as_bytes()[1],
                    digest.as_bytes()[2],
                    digest.as_bytes()[3],
                ]);
                if (round & 1) == 0 {
                    let new_left = (left ^ f) & mask_lo;
                    left = right;
                    right = new_left;
                } else {
                    let new_left = (left ^ f) & mask_hi;
                    left = right;
                    right = new_left;
                }
            }
            // After 4 swapped rounds: `left` is `half_lo` bits and `right` is `half_hi` bits.
            x = (right << half_lo) | left;
            if x < self.capacity {
                return x;
            }
        }
    }

    /// Override the post-release quarantine duration (useful for deterministic unit/E2E tests).
    pub fn with_quarantine(mut self, quarantine: Duration) -> Self {
        self.quarantine = quarantine;
        self
    }

    pub fn config(&self) -> IpamConfig {
        self.config
    }

    pub fn v4_cidr(&self) -> Ipv4Cidr {
        self.config.v4_cidr
    }

    pub fn v6_cidr(&self) -> Ipv6Cidr {
        self.config.v6_cidr
    }

    pub fn server_ipv4(&self) -> Ipv4Addr {
        self.config.v4_cidr.server_addr()
    }

    pub fn server_ipv6(&self) -> Ipv6Addr {
        self.config.v6_cidr.server_addr()
    }

    pub fn v4_prefix_len(&self) -> u8 {
        self.config.v4_cidr.prefix_len
    }

    pub fn v6_prefix_len(&self) -> u8 {
        self.config.v6_cidr.prefix_len
    }

    pub fn capacity(&self) -> usize {
        self.capacity as usize
    }

    pub fn allocated_count(&self) -> usize {
        self.session_to_lease.len()
    }

    pub fn quarantined_count(&self) -> usize {
        self.quarantine_queue.len()
    }

    /// Allocate a unique `(Ipv4Addr, Ipv6Addr)` lease for `session_id` using `Instant::now()`.
    pub fn allocate(&mut self, session_id: u64) -> Result<IpLease, IpamError> {
        self.allocate_at(session_id, Instant::now())
    }

    /// Allocate a unique `(Ipv4Addr, Ipv6Addr)` lease at monotonic timestamp `now` (`AUD-19`):
    /// consumes fresh never-used `next_index` addresses first, then recycles released indices
    /// strictly ONLY after `now - released_at >= quarantine`.
    pub fn allocate_at(&mut self, session_id: u64, now: Instant) -> Result<IpLease, IpamError> {
        if self.session_to_lease.contains_key(&session_id) {
            return Err(IpamError::SessionAlreadyAllocated(session_id));
        }
        let idx = if let Some(unconfirmed_idx) = self.free_unconfirmed.pop_front() {
            unconfirmed_idx
        } else if self.next_index < self.capacity {
            let current = self.next_index;
            self.next_index += 1;
            self.permute_index(current)
        } else if let Some(&(_, released_at)) = self.quarantine_queue.front() {
            if now.saturating_duration_since(released_at) >= self.quarantine {
                self.quarantine_queue
                    .pop_front()
                    .map(|(i, _)| i)
                    .ok_or(IpamError::PoolExhausted)?
            } else {
                return Err(IpamError::PoolExhausted);
            }
        } else {
            return Err(IpamError::PoolExhausted);
        };

        let ipv4 = self
            .config
            .v4_cidr
            .client_addr(idx)
            .ok_or(IpamError::PoolExhausted)?;
        let ipv6 = self
            .config
            .v6_cidr
            .client_addr(idx)
            .ok_or(IpamError::PoolExhausted)?;
        let lease = IpLease { ipv4, ipv6 };

        self.session_to_lease.insert(session_id, (idx, lease));
        self.v4_to_session.insert(ipv4, session_id);
        self.v6_to_session.insert(ipv6, session_id);
        Ok(lease)
    }

    /// Release `session_id`'s IPv4/IPv6 lease into the post-release quarantine queue and clear
    /// reverse routes using `Instant::now()`.
    pub fn release(&mut self, session_id: u64) -> Option<IpLease> {
        self.release_at(session_id, Instant::now())
    }

    /// Release `session_id`'s lease into quarantine stamped with `now`.
    pub fn release_at(&mut self, session_id: u64, now: Instant) -> Option<IpLease> {
        let (idx, lease) = self.session_to_lease.remove(&session_id)?;
        self.v4_to_session.remove(&lease.ipv4);
        self.v6_to_session.remove(&lease.ipv6);
        self.quarantine_queue.push_back((idx, now));
        Some(lease)
    }

    /// Release an unconfirmed lease (0 packets ever routed, e.g. post-auth capacity failure or
    /// 10s cross-shell token handover, `AUDIT-FIX-5`) directly back to the immediate free pool
    /// without imposing the 120s NAT/conntrack quarantine.
    pub fn release_unconfirmed(&mut self, session_id: u64) -> Option<IpLease> {
        let (idx, lease) = self.session_to_lease.remove(&session_id)?;
        self.v4_to_session.remove(&lease.ipv4);
        self.v6_to_session.remove(&lease.ipv6);
        self.free_unconfirmed.push_back(idx);
        Some(lease)
    }

    pub fn lease_for_session(&self, session_id: u64) -> Option<IpLease> {
        self.session_to_lease
            .get(&session_id)
            .map(|(_, lease)| *lease)
    }

    pub fn lookup_v4(&self, dst: Ipv4Addr) -> Option<u64> {
        self.v4_to_session.get(&dst).copied()
    }

    pub fn lookup_v6(&self, dst: Ipv6Addr) -> Option<u64> {
        self.v6_to_session.get(&dst).copied()
    }

    pub fn lookup_ip(&self, dst: IpAddr) -> Option<u64> {
        match dst {
            IpAddr::V4(v4) => self.lookup_v4(v4),
            IpAddr::V6(v6) => self.lookup_v6(v6),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipam_default_allocates_unique_dual_stack_leases_and_reverse_routes() {
        let mut pool = IpamPool::new(IpamConfig::default());
        assert_eq!(pool.server_ipv4(), Ipv4Addr::new(10, 66, 0, 1));
        assert_eq!(
            pool.server_ipv6(),
            Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 1)
        );
        assert_eq!(pool.capacity(), 65_533);

        let l1 = pool.allocate(1).unwrap();
        let l2 = pool.allocate(2).unwrap();
        assert_eq!(l1.ipv4, Ipv4Addr::new(10, 66, 0, 2));
        assert_eq!(l2.ipv4, Ipv4Addr::new(10, 66, 0, 3));
        assert_eq!(l1.ipv6, Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 2));
        assert_eq!(l2.ipv6, Ipv6Addr::new(0xfd70, 0, 0, 0, 0, 0, 0, 3));

        assert_eq!(pool.lookup_v4(l1.ipv4), Some(1));
        assert_eq!(pool.lookup_v6(l2.ipv6), Some(2));
        assert_eq!(pool.lookup_ip(IpAddr::V4(l2.ipv4)), Some(2));
        assert_eq!(pool.lookup_ip(IpAddr::V6(l1.ipv6)), Some(1));
        assert_eq!(pool.allocated_count(), 2);

        // Duplicate allocation for same session is rejected.
        assert_eq!(pool.allocate(1), Err(IpamError::SessionAlreadyAllocated(1)));

        // Release returns address to pool and removes reverse lookup entries.
        let released = pool.release(1).unwrap();
        assert_eq!(released, l1);
        assert_eq!(pool.lookup_v4(l1.ipv4), None);
        assert_eq!(pool.lookup_v6(l1.ipv6), None);
        assert_eq!(pool.allocated_count(), 1);

        // Next allocation MUST consume a fresh never-used index rather than immediately
        // reassigning session 1's quarantined lease (`AUD-19`).
        let l3 = pool.allocate(3).unwrap();
        assert_ne!(l3, l1);
        assert_eq!(l3.ipv4, Ipv4Addr::new(10, 66, 0, 4));
        assert_eq!(pool.lookup_v4(l3.ipv4), Some(3));
        assert_eq!(pool.lookup_v6(l3.ipv6), Some(3));
        assert_eq!(pool.quarantined_count(), 1);
    }

    #[test]
    fn ipam_pool_exhaustion_quarantine_and_recovery_on_small_cidr() {
        // 10.99.0.0/29 has 8 addresses: .0 (net), .1 (server), .2..=.6 (5 clients), .7 (bcast).
        let cfg = IpamConfig::from_cidrs("10.99.0.5/29", "fd71::/120").unwrap();
        assert_eq!(cfg.v4_cidr.network, Ipv4Addr::new(10, 99, 0, 0));
        let mut pool = IpamPool::new(cfg);
        assert_eq!(pool.capacity(), 5);
        let t0 = Instant::now();

        let mut leases = Vec::new();
        for sid in 1u64..=5 {
            leases.push(pool.allocate_at(sid, t0).unwrap());
        }
        assert_eq!(pool.allocated_count(), 5);
        assert_eq!(pool.allocate_at(6, t0), Err(IpamError::PoolExhausted));

        // Release session 3 at t0: enters 120s quarantine -> immediate or +60s allocation MUST fail!
        let freed = pool.release_at(3, t0).unwrap();
        assert_eq!(freed, leases[2]);
        assert_eq!(
            pool.allocate_at(6, t0 + Duration::from_secs(60)),
            Err(IpamError::PoolExhausted)
        );

        // Once DEFAULT_LEASE_QUARANTINE (120s) elapses, session 6 cleanly reclaims session 3's lease!
        let reused = pool
            .allocate_at(6, t0 + DEFAULT_LEASE_QUARANTINE)
            .unwrap();
        assert_eq!(reused, freed);
        assert_eq!(pool.lookup_v4(reused.ipv4), Some(6));
        assert_eq!(
            pool.allocate_at(7, t0 + DEFAULT_LEASE_QUARANTINE),
            Err(IpamError::PoolExhausted)
        );
    }

    #[test]
    fn ipam_rejects_invalid_cidrs() {
        assert!(Ipv4Cidr::parse("10.66.0.0").is_err());
        assert!(Ipv4Cidr::parse("10.66.0.0/31").is_err());
        assert!(Ipv4Cidr::parse("10.66.0.0/7").is_err());
        assert!(Ipv6Cidr::parse("fd70::/128").is_err());
        assert!(Ipv6Cidr::parse("fd70::/16").is_err());
    }

    #[test]
    fn ipam_release_unconfirmed_reuses_immediately_without_quarantine() {
        let cfg = IpamConfig::from_cidrs("10.99.0.0/29", "fd71::/120").unwrap();
        let mut pool = IpamPool::new(cfg);
        let t0 = Instant::now();
        for sid in 1u64..=5 {
            pool.allocate_at(sid, t0).unwrap();
        }
        assert_eq!(pool.allocate_at(6, t0), Err(IpamError::PoolExhausted));

        let unconfirmed = pool.release_unconfirmed(4).unwrap();
        assert_eq!(pool.quarantined_count(), 0);
        assert_eq!(pool.lookup_v4(unconfirmed.ipv4), None);

        // Immediately reusable at t0 (no 120s quarantine wait) because 0 packets were routed.
        let reused = pool.allocate_at(6, t0).unwrap();
        assert_eq!(reused, unconfirmed);
        assert_eq!(pool.lookup_v4(reused.ipv4), Some(6));
    }

    #[test]
    fn ipam_feistel_permutation_is_bijective_and_non_sequential() {
        let cfg = IpamConfig::from_cidrs("10.77.0.0/24", "fd77::/112").unwrap();
        let mut pool = IpamPool::new(cfg).with_permutation_key([0xA5u8; 16]);
        let cap = pool.capacity();
        assert_eq!(cap, 253);

        let mut seen_v4 = std::collections::HashSet::with_capacity(cap);
        let mut sequential_steps = 0usize;
        let mut prev_u32: Option<u32> = None;
        for sid in 1..=(cap as u64) {
            let lease = pool.allocate(sid).unwrap();
            assert!(seen_v4.insert(lease.ipv4), "Feistel permutation produced duplicate IP!");
            let cur = u32::from(lease.ipv4);
            if let Some(p) = prev_u32 {
                if cur == p.wrapping_add(1) {
                    sequential_steps += 1;
                }
            }
            prev_u32 = Some(cur);
        }
        assert_eq!(seen_v4.len(), cap);
        assert!(
            sequential_steps < 10,
            "expected non-sequential permuted IP allocation, got {sequential_steps} +1 steps"
        );
        assert_eq!(pool.allocate((cap as u64) + 1), Err(IpamError::PoolExhausted));
    }
}
