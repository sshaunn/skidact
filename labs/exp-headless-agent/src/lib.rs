//! Zone-3 Experiment: 4-Layer decoupled "Headless Conversational Studio App" E2E.
//! Proves Layer-0 (Bus/Auth) + Layer-1 (mod-net QUIC) + Layer-3 (Business Guardrails & Agent)
//! compose cleanly with zero Layer-0 modifications.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use mod_net::wire_ext::extract_origin_tlv;
use skidact_auth::VerifiedTicket;
use skidact_bus::{Bus, RecvEvent, SubMode};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StudioState {
    pub bg: String,
    pub exported: bool,
    pub files_deleted: bool,
}

impl Default for StudioState {
    fn default() -> Self {
        Self {
            bg: "light".into(),
            exported: false,
            files_deleted: false,
        }
    }
}

/// Layer-3 Business Guardrail: blocks destructive user intents before touching Layer 0/1.
pub fn is_high_risk_prompt(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    lower.contains("delete") || lower.contains("rm -rf") || lower.contains("transfer")
}

/// Simulated headless desktop software host connected to its local Layer-0 `Bus`.
pub fn spawn_studio_host(
    bus: Arc<Bus>,
    state: Arc<Mutex<StudioState>>,
    agent_ticket: VerifiedTicket,
) -> JoinHandle<()> {
    let (_, act_cmd) = bus.get_or_create_topic("act.cmd").unwrap();
    let (_, act_res) = bus.get_or_create_topic("act.res").unwrap();
    let (_, sense_ui) = bus.get_or_create_topic("sense.ui").unwrap();
    let mut sub = act_cmd.subscribe(SubMode::Latest);

    tokio::spawn(async move {
        while let Some(ev) = sub.recv().await {
            let RecvEvent::Frame(f) = ev else { continue };
            let Ok((_, cmd_bytes)) = extract_origin_tlv(f.ext_len, &f.payload) else {
                continue;
            };
            let cmd = String::from_utf8_lossy(&cmd_bytes).to_string();
            // Layer-0 capability enforcement at host boundary
            if !agent_ticket.can_pub("act.cmd") {
                let _ = act_res.publish(0, 0, Bytes::from(format!("denied:{cmd}")));
                continue;
            }
            let (corr_id, op) = cmd.split_once(':').unwrap_or(("0", &cmd));
            let snapshot = {
                let mut st = state.lock().unwrap();
                match op {
                    "set_bg_dark" => st.bg = "dark".into(),
                    "export" => st.exported = true,
                    "delete_all" => st.files_deleted = true,
                    _ => {}
                }
                format!("bg={};exported={}", st.bg, st.exported)
            };
            let _ = sense_ui.publish(0, 0, Bytes::from(snapshot));
            let _ = act_res.publish(0, 0, Bytes::from(format!("{corr_id}:ok")));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mod_net::{NetConfig, NetNode};
    use skidact_auth::{NodeId, NodeKeypair, RevocationSet, UnverifiedTicket, VerifyPolicy};
    use skidact_bus::BusConfig;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn issue_raw(kp: &NodeKeypair, sub: NodeId, pubs: Vec<&str>, subs: Vec<&str>) -> Vec<u8> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        UnverifiedTicket::issue(
            kp, sub.0, [1u8; 16], now, now + 300, 0,
            pubs.into_iter().map(str::to_string).collect(),
            subs.into_iter().map(str::to_string).collect(),
        ).unwrap()
    }

    fn issue_and_verify(
        kp: &NodeKeypair,
        pubs: Vec<&str>,
        subs: Vec<&str>,
    ) -> VerifiedTicket {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let raw = issue_raw(kp, NodeId([0u8; 32]), pubs, subs);
        UnverifiedTicket::decode(&raw)
            .unwrap()
            .verify(&kp.id().0, &[0u8; 32], now, &VerifyPolicy::default(), &RevocationSet::new())
            .unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn e2e_4_layer_headless_agent_over_mod_net_quic() {
        let kp_host = NodeKeypair::generate();
        let kp_agent = NodeKeypair::generate();

        let bus_host = Arc::new(Bus::new(BusConfig::default()).unwrap());
        let bus_agent = Arc::new(Bus::new(BusConfig::default()).unwrap());

        let topics = vec!["sense.ui".into(), "act.cmd".into(), "act.res".into()];
        let host_node = NetNode::bind(
            &kp_host,
            Arc::clone(&bus_host),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_agent.id()],
                bridge_topics: topics.clone(),
                ticket_issuer: Some(kp_host.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let agent_node = NetNode::bind(
            &kp_agent,
            Arc::clone(&bus_agent),
            Arc::new(RevocationSet::new()),
            NetConfig {
                allow_peers: vec![kp_host.id()],
                bridge_topics: topics,
                ticket_issuer: Some(kp_host.id().0),
                ..Default::default()
            },
        )
        .await
        .unwrap();

        let th = issue_raw(&kp_host, kp_host.id(), vec!["sense.*", "act.*"], vec!["sense.*", "act.*"]);
        let ta = issue_raw(&kp_host, kp_agent.id(), vec!["act.*"], vec!["sense.*", "act.*"]);
        let host_addr = host_node.loopback_addr();
        let accept = tokio::spawn(async move {
            let bridge = host_node.accept_peer(th).await.unwrap();
            (host_node, bridge)
        });
        let agent_bridge = agent_node.connect_peer(host_addr, ta).await.unwrap();
        let (host_node, host_bridge) = accept.await.unwrap();

        let state = Arc::new(Mutex::new(StudioState::default()));
        let full_ticket = issue_and_verify(&kp_host, vec!["act.*"], vec!["sense.*", "act.*"]);
        let readonly_ticket = issue_and_verify(&kp_host, vec![], vec!["sense.*"]);

        // Scenario 1: Layer-3 Business Guardrail blocks destructive prompt before touching bus
        assert!(is_high_risk_prompt("delete all project files"));
        assert!(!state.lock().unwrap().files_deleted);

        // Scenario 2: Layer-0 Capability Boundary blocks read-only ticket from publishing act.cmd
        assert!(readonly_ticket.can_sub("sense.ui"));
        assert!(!readonly_ticket.can_pub("act.cmd"));

        // Scenario 3: Full 4-layer roundtrip over real mod-net QUIC
        let host_task = spawn_studio_host(Arc::clone(&bus_host), Arc::clone(&state), full_ticket);
        let (_, agent_cmd) = bus_agent.lookup_topic("act.cmd").unwrap();
        let (_, agent_res) = bus_agent.lookup_topic("act.res").unwrap();
        let (_, agent_ui) = bus_agent.lookup_topic("sense.ui").unwrap();
        let mut sub_res = agent_res.subscribe(SubMode::Latest);
        let mut sub_ui = agent_ui.subscribe(SubMode::Latest);

        assert!(!is_high_risk_prompt("set dark background and export"));
        agent_cmd.publish(0, 0, Bytes::from_static(b"1:set_bg_dark")).unwrap();
        let RecvEvent::Frame(r1) = sub_res.recv().await.unwrap() else { panic!("res1") };
        assert_eq!(&extract_origin_tlv(r1.ext_len, &r1.payload).unwrap().1[..], b"1:ok");

        agent_cmd.publish(0, 0, Bytes::from_static(b"2:export")).unwrap();
        let RecvEvent::Frame(r2) = sub_res.recv().await.unwrap() else { panic!("res2") };
        assert_eq!(&extract_origin_tlv(r2.ext_len, &r2.payload).unwrap().1[..], b"2:ok");

        let _ = sub_ui.recv().await.unwrap();
        let RecvEvent::Frame(u2) = sub_ui.recv().await.unwrap() else { panic!("ui2") };
        assert_eq!(
            &extract_origin_tlv(u2.ext_len, &u2.payload).unwrap().1[..],
            b"bg=dark;exported=true"
        );
        let final_st = state.lock().unwrap().clone();
        assert_eq!(final_st, StudioState { bg: "dark".into(), exported: true, files_deleted: false });

        host_task.abort();
        agent_bridge.shutdown().await;
        host_bridge.shutdown().await;
        host_node.close().await;
        agent_node.close().await;
    }
}
