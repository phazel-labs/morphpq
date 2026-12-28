//! Latency percentile and throughput statistics for `morphpq-cli bench` and client echo tests.

use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct LatencySummary {
    pub samples: usize,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
}

impl LatencySummary {
    pub fn from_durations(durations: &[Duration]) -> Self {
        if durations.is_empty() {
            return Self {
                samples: 0,
                min_ms: 0.0,
                p50_ms: 0.0,
                p95_ms: 0.0,
                max_ms: 0.0,
                mean_ms: 0.0,
            };
        }
        let mut ms: Vec<f64> = durations.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
        ms.sort_by(|a, b| a.total_cmp(b));
        let sum: f64 = ms.iter().sum();
        Self {
            samples: ms.len(),
            min_ms: ms[0],
            p50_ms: percentile(&ms, 0.50),
            p95_ms: percentile(&ms, 0.95),
            max_ms: *ms.last().unwrap(),
            mean_ms: sum / (ms.len() as f64),
        }
    }
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 * q).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

#[derive(Debug, Clone, PartialEq)]
pub struct ThroughputSummary {
    pub packets: usize,
    pub payload_bytes_per_packet: usize,
    pub total_bytes: u64,
    pub elapsed_secs: f64,
    pub mbps: f64,
    pub gbps: f64,
    pub kpps: f64,
}

impl ThroughputSummary {
    pub fn compute(packets: usize, payload_bytes_per_packet: usize, elapsed: Duration) -> Self {
        let total_bytes = (packets as u64).saturating_mul(payload_bytes_per_packet as u64);
        let secs = elapsed.as_secs_f64().max(1e-9);
        let bits_per_sec = (total_bytes as f64 * 8.0) / secs;
        let mbps = bits_per_sec / 1_000_000.0;
        let gbps = bits_per_sec / 1_000_000_000.0;
        let kpps = (packets as f64 / secs) / 1_000.0;
        Self {
            packets,
            payload_bytes_per_packet,
            total_bytes,
            elapsed_secs: secs,
            mbps,
            gbps,
            kpps,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_percentiles_are_ordered() {
        let samples: Vec<Duration> = (1..=20).map(Duration::from_millis).collect();
        let summary = LatencySummary::from_durations(&samples);
        assert_eq!(summary.samples, 20);
        assert!((summary.min_ms - 1.0).abs() < 1e-6);
        assert!((summary.p50_ms - 10.0).abs() < 1e-6);
        assert!((summary.p95_ms - 19.0).abs() < 1e-6);
        assert!((summary.max_ms - 20.0).abs() < 1e-6);
    }

    #[test]
    fn throughput_math_matches_expected_mbps() {
        // 1,000 packets * 1,250 bytes = 1,250,000 bytes = 10,000,000 bits in 1s = 10 Mbps
        let tp = ThroughputSummary::compute(1000, 1250, Duration::from_secs(1));
        assert!((tp.mbps - 10.0).abs() < 1e-6);
        assert!((tp.gbps - 0.01).abs() < 1e-6);
        assert!((tp.kpps - 1.0).abs() < 1e-6);
    }
}
