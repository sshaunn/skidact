#![cfg(test)]

use std::time::Duration;

use bytes::Bytes;
use proptest::prelude::*;
use skidact_bus::{Bus, BusConfig, RecvEvent, SubMode};
use skidact_wire::MAX_PAYLOAD_LEN;

#[test]
fn zero_copy_8_subscribers_identical_as_ptr() {
    let bus = Bus::new(BusConfig::default()).unwrap();
    let (_, ring) = bus.get_or_create_topic("bus.zero").unwrap();
    let mut subs: Vec<_> = (0..8).map(|_| ring.subscribe(SubMode::Latest)).collect();

    let payload = Bytes::from_static(b"zero-copy-payload");
    let expected_ptr = payload.as_ptr();
    ring.publish(0x0001, 0, payload).unwrap();

    for sub in &mut subs {
        match sub.try_recv().unwrap() {
            RecvEvent::Frame(f) => {
                assert_eq!(f.payload.as_ptr(), expected_ptr);
                assert_eq!(f.flags, 0x0001);
                assert_eq!(f.ext_len, 0);
            }
            RecvEvent::Lagged(_) => panic!("unexpected lag"),
        }
    }
}

#[test]
fn slow_consumer_isolation_100k_frames_and_byte_cap() {
    let cfg = BusConfig {
        default_topic_slots: 64,
        default_topic_bytes: MAX_PAYLOAD_LEN as usize,
        max_topics: 8,
    };
    let bus = Bus::new(cfg).unwrap();
    let (_, ring) = bus.get_or_create_topic("bus.blast").unwrap();
    let mut fast = ring.subscribe(SubMode::Latest);
    let mut slow = ring.subscribe(SubMode::Latest);

    let msg = Bytes::from(vec![0xABu8; 32 * 1024]);
    let mut fast_frames = 0usize;
    for i in 0..100_000u64 {
        ring.publish(0, 0, msg.clone()).unwrap();
        if i % 16 == 0 {
            while let Some(ev) = fast.try_recv() {
                if let RecvEvent::Frame(f) = ev {
                    fast_frames += 1;
                    assert!(f.seq >= 1);
                }
            }
        }
    }
    while let Some(ev) = fast.try_recv() {
        if matches!(ev, RecvEvent::Frame(_)) {
            fast_frames += 1;
        }
    }
    assert!(fast_frames > 0);
    assert!(ring.retained_bytes() <= cfg.default_topic_bytes);
    assert!(matches!(slow.try_recv(), Some(RecvEvent::Lagged(d)) if d > 99_000));
}

#[test]
fn since_replay_transitions_seamlessly_to_live_without_gaps() {
    let bus = Bus::new(BusConfig::default()).unwrap();
    let (_, ring) = bus.get_or_create_topic("bus.replay").unwrap();
    for i in 1..=5u64 {
        ring.publish(0, 0, Bytes::from(vec![i as u8; 8])).unwrap();
    }
    let mut sub = ring.subscribe(SubMode::Since(Duration::from_secs(10)));
    ring.publish(0, 0, Bytes::from(vec![6u8; 8])).unwrap();
    ring.publish(0, 0, Bytes::from(vec![7u8; 8])).unwrap();

    let mut seqs = Vec::new();
    while let Some(RecvEvent::Frame(f)) = sub.try_recv() {
        seqs.push(f.seq);
    }
    assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6, 7]);
}

proptest! {
    #[test]
    fn prop_ring_monotonic_seq_and_strict_byte_bounds(
        ops in prop::collection::vec((0u8..3u8, 1usize..4096usize), 1..200)
    ) {
        let cfg = BusConfig {
            default_topic_slots: 16,
            default_topic_bytes: MAX_PAYLOAD_LEN as usize,
            max_topics: 4,
        };
        let bus = Bus::new(cfg).unwrap();
        let (_, ring) = bus.get_or_create_topic("bus.prop").unwrap();
        let mut sub = ring.subscribe(SubMode::Since(Duration::from_secs(5)));
        let mut last_seq = 0u64;
        for (op, sz) in ops {
            match op {
                0 | 1 => {
                    ring.publish(0, 0, Bytes::from(vec![1u8; sz])).unwrap();
                    prop_assert!(ring.retained_bytes() <= cfg.default_topic_bytes);
                }
                _ => {
                    while let Some(ev) = sub.try_recv() {
                        if let RecvEvent::Frame(f) = ev {
                            prop_assert!(f.seq > last_seq);
                            last_seq = f.seq;
                        }
                    }
                }
            }
        }
    }
}
