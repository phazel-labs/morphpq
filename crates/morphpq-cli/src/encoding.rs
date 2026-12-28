//! Zero-dependency constant-discipline Hex and RFC 4648 Base64 codecs.

use std::fmt;
use zeroize::Zeroize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodingError {
    OddHexLength,
    InvalidHexChar(usize),
    InvalidBase64Length,
    InvalidBase64Char(usize),
    InvalidBase64Padding,
    WrongByteLength { expected: usize, actual: usize },
}

impl fmt::Display for EncodingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OddHexLength => write!(f, "hex string must have an even number of characters"),
            Self::InvalidHexChar(pos) => write!(f, "invalid hex character at byte offset {pos}"),
            Self::InvalidBase64Length => write!(f, "base64 input length must be a multiple of 4"),
            Self::InvalidBase64Char(pos) => {
                write!(f, "invalid base64 character at byte offset {pos}")
            }
            Self::InvalidBase64Padding => write!(f, "invalid base64 padding"),
            Self::WrongByteLength { expected, actual } => {
                write!(f, "expected {expected} bytes, got {actual}")
            }
        }
    }
}

impl std::error::Error for EncodingError {}

pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn hex_decode(input: &str) -> Result<Vec<u8>, EncodingError> {
    let s = input.trim();
    if s.len() % 2 != 0 {
        return Err(EncodingError::OddHexLength);
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let Some(hi) = decode_nibble(bytes[i]) else {
            out.zeroize();
            return Err(EncodingError::InvalidHexChar(i));
        };
        let Some(lo) = decode_nibble(bytes[i + 1]) else {
            out.zeroize();
            return Err(EncodingError::InvalidHexChar(i + 1));
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

pub fn hex_decode_array<const N: usize>(input: &str) -> Result<[u8; N], EncodingError> {
    let mut bytes = hex_decode(input)?;
    let actual = bytes.len();
    if actual != N {
        bytes.zeroize();
        return Err(EncodingError::WrongByteLength {
            expected: N,
            actual,
        });
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(arr)
}

fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | (bytes[i + 2] as u32);
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(B64_TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = (bytes[i] as u32) << 16;
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(B64_TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, EncodingError> {
    let mut filtered: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    if filtered.len() % 4 != 0 {
        filtered.zeroize();
        return Err(EncodingError::InvalidBase64Length);
    }

    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    let chunks = filtered.len() / 4;
    for chunk_idx in 0..chunks {
        let base = chunk_idx * 4;
        let is_last = chunk_idx + 1 == chunks;
        let c0 = filtered[base];
        let c1 = filtered[base + 1];
        let c2 = filtered[base + 2];
        let c3 = filtered[base + 3];

        let Some(v0) = decode_b64_char(c0) else {
            filtered.zeroize();
            out.zeroize();
            return Err(EncodingError::InvalidBase64Char(base));
        };
        let Some(v1) = decode_b64_char(c1) else {
            filtered.zeroize();
            out.zeroize();
            return Err(EncodingError::InvalidBase64Char(base + 1));
        };

        match (c2, c3) {
            (b'=', b'=') => {
                if !is_last || (v1 & 0x0F) != 0 {
                    filtered.zeroize();
                    out.zeroize();
                    return Err(EncodingError::InvalidBase64Padding);
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            (b'=', _) => {
                filtered.zeroize();
                out.zeroize();
                return Err(EncodingError::InvalidBase64Padding);
            }
            (_, b'=') => {
                if !is_last {
                    filtered.zeroize();
                    out.zeroize();
                    return Err(EncodingError::InvalidBase64Padding);
                }
                let Some(v2) = decode_b64_char(c2) else {
                    filtered.zeroize();
                    out.zeroize();
                    return Err(EncodingError::InvalidBase64Char(base + 2));
                };
                if (v2 & 0x03) != 0 {
                    filtered.zeroize();
                    out.zeroize();
                    return Err(EncodingError::InvalidBase64Padding);
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            }
            _ => {
                let Some(v2) = decode_b64_char(c2) else {
                    filtered.zeroize();
                    out.zeroize();
                    return Err(EncodingError::InvalidBase64Char(base + 2));
                };
                let Some(v3) = decode_b64_char(c3) else {
                    filtered.zeroize();
                    out.zeroize();
                    return Err(EncodingError::InvalidBase64Char(base + 3));
                };
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
                out.push(((v2 & 0x03) << 6) | v3);
            }
        }
    }
    filtered.zeroize();
    Ok(out)
}

pub fn base64_decode_array<const N: usize>(input: &str) -> Result<[u8; N], EncodingError> {
    let mut bytes = base64_decode(input)?;
    let actual = bytes.len();
    if actual != N {
        bytes.zeroize();
        return Err(EncodingError::WrongByteLength {
            expected: N,
            actual,
        });
    }
    let mut arr = [0u8; N];
    arr.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(arr)
}

fn decode_b64_char(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_and_errors() {
        let data = [0x00u8, 0x0f, 0xa5, 0xff, 0x42];
        let enc = hex_encode(&data);
        assert_eq!(enc, "000fa5ff42");
        assert_eq!(hex_decode(&enc).unwrap(), data);
        assert_eq!(hex_decode("000FA5FF42").unwrap(), data);
        assert!(matches!(hex_decode("abc"), Err(EncodingError::OddHexLength)));
        assert!(matches!(hex_decode("zz"), Err(EncodingError::InvalidHexChar(0))));
    }

    #[test]
    fn base64_rfc4648_vectors() {
        let vectors = [
            (b"".as_slice(), ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, expected) in vectors {
            assert_eq!(base64_encode(raw), expected);
            assert_eq!(base64_decode(expected).unwrap(), raw);
        }
        assert!(matches!(
            base64_decode("Zm8"),
            Err(EncodingError::InvalidBase64Length)
        ));
        assert!(matches!(
            base64_decode("Zg=a"),
            Err(EncodingError::InvalidBase64Padding)
        ));
    }
}
