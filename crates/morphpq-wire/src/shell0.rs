//! Shell 0 (`RawUdp`, ID `0x00`): Direct framing over UDP (`SPEC.md` §6).
//!
//! Wraps `morphpq-core` handshake fragments and transport packets with zero wire overhead.
//! Any empty or oversized datagram is immediately rejected with `WireError::SilentDrop`.

use crate::WireError;

/// Maximum raw UDP datagram payload permitted for Shell 0 (64 KiB IPv4/IPv6 ceiling minus headers).
pub const MAX_UDP_DATAGRAM_LEN: usize = 65_507;

/// Stateless direct UDP wire shell (`0x00`).
#[derive(Debug, Clone, Copy, Default)]
pub struct RawUdpShell;

impl RawUdpShell {
    pub const fn new() -> Self {
        Self
    }

    /// Wrap a raw `morphpq-core` binary frame for direct UDP transmission.
    pub fn wrap(&self, raw_frame: &[u8]) -> Result<Vec<u8>, WireError> {
        if raw_frame.is_empty() || raw_frame.len() > MAX_UDP_DATAGRAM_LEN {
            return Err(WireError::InvalidFrame);
        }
        Ok(raw_frame.to_vec())
    }

    /// Validate and borrow an incoming Shell 0 UDP datagram without copying.
    pub fn unwrap<'a>(&self, datagram: &'a [u8]) -> Result<&'a [u8], WireError> {
        if datagram.is_empty() || datagram.len() > MAX_UDP_DATAGRAM_LEN {
            return Err(WireError::SilentDrop);
        }
        Ok(datagram)
    }
}
