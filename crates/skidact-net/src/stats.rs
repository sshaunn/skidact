use std::time::Duration;

/// Live QUIC path statistics snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportStats {
    rtt: Duration,
    is_relay: bool,
    cwnd: u64,
    lost_bytes: u64,
    sent_bytes: u64,
    congestion_events: u64,
    bandwidth_estimate: Option<u64>,
    lost_packets: u64,
    sent_packets: u64,
    path_id: u64,
    current_mtu: u16,
}

impl TransportStats {
    pub(crate) fn from_path_stats(
        is_relay: bool,
        path_id: u64,
        ps: &iroh::endpoint::PathStats,
    ) -> Self {
        Self {
            rtt: ps.rtt,
            is_relay,
            cwnd: ps.cwnd,
            lost_bytes: ps.lost_bytes,
            sent_bytes: ps.sent_bytes,
            congestion_events: ps.congestion_events,
            bandwidth_estimate: ps.bandwidth_estimate,
            lost_packets: ps.lost_packets,
            sent_packets: ps.sent_packets,
            path_id,
            current_mtu: ps.current_mtu,
        }
    }

    #[must_use]
    pub fn rtt(&self) -> Duration {
        self.rtt
    }

    #[must_use]
    pub fn is_relay(&self) -> bool {
        self.is_relay
    }

    #[must_use]
    pub fn cwnd(&self) -> u64 {
        self.cwnd
    }

    #[must_use]
    pub fn lost_bytes(&self) -> u64 {
        self.lost_bytes
    }

    #[must_use]
    pub fn sent_bytes(&self) -> u64 {
        self.sent_bytes
    }

    #[must_use]
    pub fn congestion_events(&self) -> u64 {
        self.congestion_events
    }

    #[must_use]
    pub fn bandwidth_estimate(&self) -> Option<u64> {
        self.bandwidth_estimate
    }

    #[must_use]
    pub fn lost_packets(&self) -> u64 {
        self.lost_packets
    }

    #[must_use]
    pub fn sent_packets(&self) -> u64 {
        self.sent_packets
    }

    #[must_use]
    pub fn path_id(&self) -> u64 {
        self.path_id
    }

    #[must_use]
    pub fn current_mtu(&self) -> u16 {
        self.current_mtu
    }
}

struct PathIdExtractor(u64);

impl PathIdExtractor {
    fn mix_u64(&mut self, mut x: u64) {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        self.0 ^= x;
        self.0 = self.0.rotate_left(13).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

impl core::hash::Hasher for PathIdExtractor {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0 ^ 0xcbf2_9ce4_8422_2325u64;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h;
    }
    fn write_u32(&mut self, i: u32) {
        self.mix_u64(u64::from(i));
    }
    fn write_u64(&mut self, i: u64) {
        self.mix_u64(i);
    }
}

fn path_id_u64(id: iroh::endpoint::PathId) -> u64 {
    use core::hash::{Hash, Hasher};
    let mut h = PathIdExtractor(0);
    id.hash(&mut h);
    h.finish()
}

impl crate::PeerSession {
    fn with_selected_path<R>(&self, f: impl FnOnce(&iroh::endpoint::Path<'_>) -> R) -> Option<R> {
        let paths = self.state.conn.paths();
        let p = paths
            .iter()
            .find(|p| p.is_selected())
            .or_else(|| paths.iter().next())?;
        Some(f(&p))
    }

    #[must_use]
    pub fn path_rtt(&self) -> Option<Duration> {
        self.with_selected_path(|p| p.rtt())
    }

    #[must_use]
    pub fn transport_stats(&self) -> Option<TransportStats> {
        self.with_selected_path(|p| {
            let ps = p.stats();
            TransportStats::from_path_stats(p.is_relay(), path_id_u64(p.id()), &ps)
        })
    }
}
