use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proptest::prelude::*;
use skidact_core::SharedBytes;
use skidact_core::auth::{NodeKeypair, RevocationSet, UnverifiedTicket, random_ticket_id};
use skidact_net::{Invite, NetConfig, NetNode, PeerSession, UniBackpressure};

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct LoopbackPair {
    rt: tokio::runtime::Runtime,
    host_node: Arc<NetNode>,
    client_node: Arc<NetNode>,
    host_sess: Arc<PeerSession>,
    client_sess: Arc<PeerSession>,
}

impl LoopbackPair {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        let (host_node, client_node, host_sess, client_sess) = rt.block_on(async {
            let host_kp = NodeKeypair::generate()?;
            let client_kp = NodeKeypair::generate()?;
            let host_node = Arc::new(
                NetNode::bind(
                    &host_kp,
                    Arc::new(RevocationSet::new()),
                    NetConfig::default()
                        .with_allow_peers(vec![client_kp.id()])
                        .with_ticket_issuer(host_kp.id())
                        .with_max_uni_streams(64),
                )
                .await?,
            );
            let client_node = Arc::new(
                NetNode::bind(
                    &client_kp,
                    Arc::new(RevocationSet::new()),
                    NetConfig::default()
                        .with_allow_peers(vec![host_kp.id()])
                        .with_ticket_issuer(host_kp.id())
                        .with_max_uni_streams(64),
                )
                .await?,
            );

            let now = now_s();
            let ticket = UnverifiedTicket::issue(
                &host_kp,
                client_kp.id(),
                random_ticket_id()?,
                now.saturating_sub(5),
                now + 300,
                0,
                vec![
                    "uni.t0".into(),
                    "uni.t1".into(),
                    "uni.t2".into(),
                    "uni.t3".into(),
                ],
            )?;

            let h_accept = tokio::spawn({
                let host_node = Arc::clone(&host_node);
                async move { host_node.accept_peer().await }
            });
            let invite = Invite::new(host_node.peer_addr(), ticket);
            let client_sess = Arc::new(client_node.connect_invite(&invite).await?);
            let host_sess = Arc::new(h_accept.await??);
            Ok::<_, Box<dyn std::error::Error>>((host_node, client_node, host_sess, client_sess))
        })?;

        Ok(Self {
            rt,
            host_node,
            client_node,
            host_sess,
            client_sess,
        })
    }

    fn shutdown(self) {
        self.rt.block_on(async {
            self.client_sess.shutdown().await;
            self.host_sess.shutdown().await;
            self.client_node.close().await;
            self.host_node.close().await;
        });
    }
}

#[derive(Debug, Clone)]
enum Step {
    SendBatch { topics: Vec<u8>, drain_after: usize },
}

fn topic_name(idx: u8) -> &'static str {
    match idx % 4 {
        0 => "uni.t0",
        1 => "uni.t1",
        2 => "uni.t2",
        _ => "uni.t3",
    }
}

fn step_strategy() -> impl Strategy<Value = Step> {
    (prop::collection::vec(0u8..4, 1..=12), 0usize..=12).prop_map(|(topics, drain_after)| {
        Step::SendBatch {
            topics,
            drain_after,
        }
    })
}

#[test]
fn proptest_uni_backpressure_and_ordering_state_machine() {
    let pair = LoopbackPair::new().unwrap();

    let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases: 48,
        ..proptest::test_runner::Config::default()
    });

    let strategy = (
        any::<bool>(),
        prop_oneof![
            Just(0usize),
            Just(1usize),
            2usize..=12usize,
            Just(5000usize),
        ],
        prop::collection::vec(step_strategy(), 1..=6),
    );

    let res = runner.run(&strategy, |(drop_oldest, raw_cap, steps)| {
        pair.rt.block_on(async {
            let expected_cap = raw_cap.clamp(1, 4096);
            let bp = if drop_oldest {
                UniBackpressure::drop_oldest(raw_cap)
            } else {
                UniBackpressure::drop_newest(raw_cap)
            };
            prop_assert_eq!(bp.capacity(), raw_cap);

            let mut rx = pair.host_sess.open_uni_receiver(bp);
            prop_assert_eq!(rx.capacity(), expected_cap);

            let mut model_q: VecDeque<(String, Vec<u8>)> = VecDeque::new();
            let mut model_dropped: u64 = 0;
            let mut total_sent: u64 = 0;
            let mut total_received: u64 = 0;
            let mut seen_seqs_per_topic: HashMap<String, HashSet<u64>> = HashMap::new();
            let mut last_seq_per_topic: HashMap<String, u64> = HashMap::new();

            for (
                batch_idx,
                Step::SendBatch {
                    topics,
                    drain_after,
                },
            ) in steps.iter().enumerate()
            {
                for (item_idx, &t_idx) in topics.iter().enumerate() {
                    let topic = topic_name(t_idx);
                    let marker = format!("b{batch_idx}-i{item_idx}");
                    let payload = SharedBytes::from(marker.as_bytes().to_vec());

                    let send_res = pair.client_sess.send_uni(topic, payload).await;
                    total_sent += 1;

                    if drop_oldest {
                        prop_assert!(send_res.is_ok(), "DropOldest send_uni failed: {send_res:?}");
                        if model_q.len() >= expected_cap {
                            let _ = model_q.pop_front();
                            model_dropped += 1;
                        }
                        model_q.push_back((topic.to_string(), marker.into_bytes()));
                    } else {
                        if model_q.len() >= expected_cap {
                            model_dropped += 1;
                        } else {
                            prop_assert!(
                                send_res.is_ok(),
                                "DropNewest non-full send_uni failed: {send_res:?}"
                            );
                            model_q.push_back((topic.to_string(), marker.into_bytes()));
                        }
                    }

                    // Allow the host's uni acceptor to process this stream before the next send
                    // so stream acceptance order matches send order.
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                    while rx.dropped_count() < model_dropped {
                        prop_assert!(
                            tokio::time::Instant::now() < deadline,
                            "timed out waiting for dropped_count {} -> {}",
                            rx.dropped_count(),
                            model_dropped
                        );
                        let _ = tokio::time::timeout(
                            Duration::from_millis(1),
                            std::future::pending::<()>(),
                        )
                        .await;
                    }
                    // Give a brief moment for non-dropping frames to enqueue.
                    let _ = tokio::time::timeout(
                        Duration::from_millis(1),
                        std::future::pending::<()>(),
                    )
                    .await;
                }

                let to_drain = (*drain_after).min(model_q.len());
                for _ in 0..to_drain {
                    let frame = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                        .await
                        .map_err(|_| TestCaseError::fail("recv timeout"))?
                        .ok_or_else(|| TestCaseError::fail("unexpected channel close"))?;
                    total_received += 1;
                    let (exp_topic, exp_payload) = model_q
                        .pop_front()
                        .ok_or_else(|| TestCaseError::fail("model queue underflow"))?;
                    prop_assert_eq!(frame.topic(), exp_topic.as_str());
                    prop_assert_eq!(frame.payload().as_slice(), exp_payload.as_slice());

                    let seen = seen_seqs_per_topic
                        .entry(frame.topic().to_string())
                        .or_default();
                    prop_assert!(seen.insert(frame.seq()), "duplicate seq {}", frame.seq());
                    if let Some(&prev) = last_seq_per_topic.get(frame.topic()) {
                        prop_assert!(
                            frame.seq() > prev,
                            "non-monotonic seq for {}: {} <= {}",
                            frame.topic(),
                            frame.seq(),
                            prev
                        );
                    }
                    last_seq_per_topic.insert(frame.topic().to_string(), frame.seq());
                }
            }

            // Final drain of all remaining queued items.
            let remaining = model_q.len();
            for _ in 0..remaining {
                let frame = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                    .await
                    .map_err(|_| TestCaseError::fail("final recv timeout"))?
                    .ok_or_else(|| TestCaseError::fail("unexpected final channel close"))?;
                total_received += 1;
                let (exp_topic, exp_payload) = model_q
                    .pop_front()
                    .ok_or_else(|| TestCaseError::fail("final model queue underflow"))?;
                prop_assert_eq!(frame.topic(), exp_topic.as_str());
                prop_assert_eq!(frame.payload().as_slice(), exp_payload.as_slice());
            }

            prop_assert!(
                rx.try_recv().is_none(),
                "queue should be empty after full drain"
            );
            prop_assert_eq!(rx.dropped_count(), model_dropped);
            prop_assert_eq!(total_received + rx.dropped_count(), total_sent);
            Ok(())
        })
    });

    pair.shutdown();
    res.unwrap();
}

#[test]
fn proptest_filtered_uni_demux_isolation_and_multi_subscriber() {
    let pair = LoopbackPair::new().unwrap();

    let mut runner = proptest::test_runner::TestRunner::new(proptest::test_runner::Config {
        cases: 24,
        ..proptest::test_runner::Config::default()
    });

    let strategy = (
        1usize..=8usize,
        1usize..=8usize,
        prop::collection::vec(0u8..4, 1..=20),
    );

    let res = runner.run(&strategy, |(cap_a, cap_b, topics)| {
        pair.rt.block_on(async {
            let mut rx_t0 = pair.host_sess.open_uni_receiver_filtered(
                UniBackpressure::drop_oldest(cap_a),
                vec!["uni.t0".into()],
            );
            let mut rx_t1 = pair.host_sess.open_uni_receiver_filtered(
                UniBackpressure::drop_newest(cap_b),
                vec!["uni.t1".into()],
            );

            let mut sent_t0 = 0usize;
            let mut sent_t1 = 0usize;

            for (i, &t) in topics.iter().enumerate() {
                let topic = topic_name(t);
                let payload = SharedBytes::from(vec![i as u8]);
                let _ = pair.client_sess.send_uni(topic, payload).await;
                if topic == "uni.t0" {
                    sent_t0 += 1;
                } else if topic == "uni.t1" {
                    sent_t1 += 1;
                }
            }

            // Wait for deliveries to settle.
            let expected_t0 = sent_t0.min(cap_a);
            let expected_t1 = sent_t1.min(cap_b);

            let mut got_t0 = 0usize;
            for _ in 0..expected_t0 {
                let frame = tokio::time::timeout(Duration::from_secs(2), rx_t0.recv())
                    .await
                    .map_err(|_| TestCaseError::fail("t0 recv timeout"))?
                    .ok_or_else(|| TestCaseError::fail("t0 closed"))?;
                prop_assert_eq!(frame.topic(), "uni.t0");
                got_t0 += 1;
            }
            prop_assert!(rx_t0.try_recv().is_none());
            prop_assert_eq!(got_t0 as u64 + rx_t0.dropped_count(), sent_t0 as u64);

            let mut got_t1 = 0usize;
            for _ in 0..expected_t1 {
                let frame = tokio::time::timeout(Duration::from_secs(2), rx_t1.recv())
                    .await
                    .map_err(|_| TestCaseError::fail("t1 recv timeout"))?
                    .ok_or_else(|| TestCaseError::fail("t1 closed"))?;
                prop_assert_eq!(frame.topic(), "uni.t1");
                got_t1 += 1;
            }
            prop_assert!(rx_t1.try_recv().is_none());
            prop_assert_eq!(got_t1 as u64 + rx_t1.dropped_count(), sent_t1 as u64);

            Ok(())
        })
    });

    pair.shutdown();
    res.unwrap();
}
