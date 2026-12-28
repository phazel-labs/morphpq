// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `#![no_std]` Zero-Allocation Pre-Allocated Packet Slab Arena & Burst Vector Descriptor (`Faz I`).
//!
//! Eliminates per-packet heap allocations (`Vec<u8>` `malloc`/`free` churn) on high-throughput
//! tunnel data-plane hot paths while scrubbing active plaintext/ciphertext bytes on slot release.

use zeroize::Zeroize;

/// Canonical pre-allocated slot capacity (`2,048 B`), accommodating Ethernet `1,500 B`,
/// IPv6/mobile `1,280 B`, and outer double-encapsulated relay frames without reallocation.
pub const PACKET_ARENA_SLOT_LEN: usize = 2_048;

/// Maximum packets processed per batched wake cycle (`BatchIo` vector width = `32`).
pub const MAX_BATCH_PACKETS: usize = 32;

/// Descriptor referencing an active slice inside a [`PacketArena`] slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaSpan {
    pub slot_idx: u16,
    pub offset: u16,
    pub len: u16,
}

impl ArenaSpan {
    pub const EMPTY: Self = Self {
        slot_idx: 0,
        offset: 0,
        len: 0,
    };
}

/// Fixed-capacity burst vector holding up to [`MAX_BATCH_PACKETS`] [`ArenaSpan`] descriptors
/// with zero heap allocations (`#![no_std]`).
#[derive(Debug, Clone)]
pub struct PacketBatch {
    spans: [ArenaSpan; MAX_BATCH_PACKETS],
    count: usize,
}

impl Default for PacketBatch {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketBatch {
    pub const fn new() -> Self {
        Self {
            spans: [ArenaSpan::EMPTY; MAX_BATCH_PACKETS],
            count: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    #[inline]
    pub const fn is_full(&self) -> bool {
        self.count >= MAX_BATCH_PACKETS
    }

    #[inline]
    pub fn clear(&mut self) {
        self.count = 0;
    }

    #[inline]
    pub fn push(&mut self, span: ArenaSpan) -> bool {
        if self.count >= MAX_BATCH_PACKETS {
            return false;
        }
        self.spans[self.count] = span;
        self.count += 1;
        true
    }

    #[inline]
    pub fn as_slice(&self) -> &[ArenaSpan] {
        &self.spans[..self.count]
    }
}

/// Fixed-capacity `O(1)` `#![no_std]` packet buffer slab arena (`SLOTS <= 4096`).
///
/// Tracks each slot's dirty high-water mark so `release()` zeroizes only touched bytes in `O(len)`
/// rather than blindly zeroing untouched tail memory, and scrubs all buffers on `Drop`.
pub struct PacketArena<const SLOTS: usize = 64> {
    buffers: [[u8; PACKET_ARENA_SLOT_LEN]; SLOTS],
    dirty_high_water: [u16; SLOTS],
    in_use: [bool; SLOTS],
    free_stack: [u16; SLOTS],
    free_top: usize,
}

impl<const SLOTS: usize> Default for PacketArena<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize> PacketArena<SLOTS> {
    /// Construct a fresh zero-initialized `PacketArena` with all `SLOTS` available in `O(SLOTS)`.
    pub fn new() -> Self {
        assert!(SLOTS > 0 && SLOTS <= 4_096);
        let mut free_stack = [0u16; SLOTS];
        let mut i = 0usize;
        while i < SLOTS {
            // Reverse order so slot `0` is popped first for optimal L1/L2 cache locality.
            free_stack[i] = (SLOTS - 1 - i) as u16;
            i += 1;
        }
        Self {
            buffers: [[0u8; PACKET_ARENA_SLOT_LEN]; SLOTS],
            dirty_high_water: [0u16; SLOTS],
            in_use: [false; SLOTS],
            free_stack,
            free_top: SLOTS,
        }
    }

    #[inline]
    pub const fn capacity(&self) -> usize {
        SLOTS
    }

    #[inline]
    pub const fn available(&self) -> usize {
        self.free_top
    }

    #[inline]
    pub const fn in_flight(&self) -> usize {
        SLOTS - self.free_top
    }

    /// Checkout an unused `2,048 B` slot in `O(1)` (`0` heap allocations).
    #[inline]
    pub fn acquire(&mut self) -> Option<u16> {
        if self.free_top == 0 {
            return None;
        }
        self.free_top -= 1;
        let idx = self.free_stack[self.free_top];
        let u = usize::from(idx);
        self.in_use[u] = true;
        self.dirty_high_water[u] = PACKET_ARENA_SLOT_LEN as u16;
        Some(idx)
    }

    /// Record the actual written byte length (`<= 2,048 B`) so `release` scrubs only touched bytes.
    #[inline]
    pub fn mark_written(&mut self, slot_idx: u16, written_len: usize) {
        let u = usize::from(slot_idx);
        if u < SLOTS && self.in_use[u] {
            let clamped = written_len.min(PACKET_ARENA_SLOT_LEN) as u16;
            self.dirty_high_water[u] = clamped;
        }
    }

    /// Immutable view of an acquired slot's buffer.
    #[inline]
    pub fn slot(&self, slot_idx: u16) -> Option<&[u8; PACKET_ARENA_SLOT_LEN]> {
        let u = usize::from(slot_idx);
        if u < SLOTS && self.in_use[u] {
            Some(&self.buffers[u])
        } else {
            None
        }
    }

    /// Mutable view of an acquired slot's buffer.
    #[inline]
    pub fn slot_mut(&mut self, slot_idx: u16) -> Option<&mut [u8; PACKET_ARENA_SLOT_LEN]> {
        let u = usize::from(slot_idx);
        if u < SLOTS && self.in_use[u] {
            self.dirty_high_water[u] = PACKET_ARENA_SLOT_LEN as u16;
            Some(&mut self.buffers[u])
        } else {
            None
        }
    }

    /// Read slice referenced by `span`.
    #[inline]
    pub fn span_bytes(&self, span: ArenaSpan) -> Option<&[u8]> {
        let buf = self.slot(span.slot_idx)?;
        let start = usize::from(span.offset);
        let end = start.checked_add(usize::from(span.len))?;
        if end <= PACKET_ARENA_SLOT_LEN {
            Some(&buf[start..end])
        } else {
            None
        }
    }

    /// Scrub touched bytes via `Zeroize` and return `slot_idx` to the `O(1)` free stack.
    /// Idempotent against double-release (`false` if already free or out of range).
    #[inline]
    pub fn release(&mut self, slot_idx: u16) -> bool {
        let u = usize::from(slot_idx);
        if u >= SLOTS || !self.in_use[u] {
            return false;
        }
        let dirty = usize::from(self.dirty_high_water[u]).min(PACKET_ARENA_SLOT_LEN);
        self.buffers[u][..dirty].zeroize();
        self.dirty_high_water[u] = 0;
        self.in_use[u] = false;
        self.free_stack[self.free_top] = slot_idx;
        self.free_top += 1;
        true
    }

    /// Release every slot referenced inside `batch` and clear `batch`.
    pub fn release_batch(&mut self, batch: &mut PacketBatch) {
        for &span in batch.as_slice() {
            let _ = self.release(span.slot_idx);
        }
        batch.clear();
    }
}

impl<const SLOTS: usize> Drop for PacketArena<SLOTS> {
    fn drop(&mut self) {
        for slot in &mut self.buffers {
            slot.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arena_checkout_zeroize_release_and_batch_invariants() {
        let mut arena: PacketArena<8> = PacketArena::new();
        assert_eq!(arena.available(), 8);

        let s0 = arena.acquire().unwrap();
        assert_eq!(s0, 0);
        arena.slot_mut(s0).unwrap()[..12].copy_from_slice(b"secret-frame");
        arena.mark_written(s0, 12);

        let mut batch = PacketBatch::new();
        assert!(batch.push(ArenaSpan {
            slot_idx: s0,
            offset: 0,
            len: 12,
        }));
        assert_eq!(arena.span_bytes(batch.as_slice()[0]).unwrap(), b"secret-frame");

        // Double release guard after batch release.
        arena.release_batch(&mut batch);
        assert!(batch.is_empty());
        assert_eq!(arena.available(), 8);
        assert!(!arena.release(s0));

        // Re-acquiring s0 must yield scrubbed zero bytes.
        let s0_again = arena.acquire().unwrap();
        assert_eq!(s0_again, 0);
        assert_eq!(&arena.slot(s0_again).unwrap()[..16], &[0u8; 16]);
        assert!(arena.release(s0_again));
    }
}
