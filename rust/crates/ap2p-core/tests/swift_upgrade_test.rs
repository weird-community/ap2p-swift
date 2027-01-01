use ap2p_core::config::{CoverTrafficConfig, IpPrivacy, MailboxRotation, NamespaceConfig, RoomLimits};
use ap2p_core::derivations::RoomSecret;
use ap2p_core::error::CoreError;
use ap2p_core::identity::{fingerprint, HybridIdentity, CAP_ALL};
use ap2p_core::mailbox::MailboxEngine;
use ap2p_core::pq::EntropySource;
use ap2p_core::room::{RoomCommand, RoomEngine, RoomInput};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};

struct DetRng(u64);
impl EntropySource for DetRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (self.0 >> 56) as u8;
        }
    }
}

fn peer_id(byte: u8) -> String {
    format!("{:02x}", byte).repeat(16)
}

fn route_cmds(
    sender: &str,
    cmds: Vec<RoomCommand>,
    engines: &mut [(&str, &mut RoomEngine)],
    now_ms: u64,
    rng: &mut dyn EntropySource,
    msgs: &mut Vec<(String, String, Value)>,
    bins: &mut Vec<(String, String, Vec<u8>)>,
) {
    let mut queue = std::collections::VecDeque::new();
    for c in cmds {
        queue.push_back((sender.to_string(), c));
    }
    while let Some((from, cmd)) = queue.pop_front() {
        match cmd {
            RoomCommand::SendWsSignal { to, payload } => {
                if let Some((_, eng)) = engines.iter_mut().find(|(id, _)| *id == to) {
                    for out in eng.handle_input(now_ms, rng, RoomInput::WsSignal { from: from.clone(), payload }) {
                        queue.push_back((to.clone(), out));
                    }
                }
            }
            RoomCommand::SendDcText { to, text } => {
                if let Some((_, eng)) = engines.iter_mut().find(|(id, _)| *id == to) {
                    for out in eng.handle_input(now_ms, rng, RoomInput::DcText { from: from.clone(), text }) {
                        queue.push_back((to.clone(), out));
                    }
                }
            }
            RoomCommand::SendDcBinary { to, data } => {
                if let Some((_, eng)) = engines.iter_mut().find(|(id, _)| *id == to) {
                    for out in eng.handle_input(now_ms, rng, RoomInput::DcBinary { from: from.clone(), data }) {
                        queue.push_back((to.clone(), out));
                    }
                }
            }
            RoomCommand::EmitMessage { from: f, payload } => {
                msgs.push((from.clone(), f, payload));
            }
            RoomCommand::EmitBinary { from: f, data } => {
                bins.push((from.clone(), f, data));
            }
            _ => {}
        }
    }
}

#[test]
fn from_key_seeds_preserves_raw_keys_and_matches_fingerprint() {
    let ed_seed = [0x42u8; 32];
    let ml_seed = [0x99u8; 32];
    let cfg_a = NamespaceConfig::new("app.alpha/v1").unwrap();
    let cfg_b = NamespaceConfig::new("app.beta/v1").unwrap();

    let id_raw = HybridIdentity::from_key_seeds(&ed_seed, &ml_seed).unwrap();
    assert!(HybridIdentity::from_key_seeds(&[0u8; 32], &ml_seed).is_err());
    assert!(HybridIdentity::from_key_seeds(&ed_seed, &[0u8; 32]).is_err());
    let id_b64 = HybridIdentity::from_key_seeds_b64url(
        &URL_SAFE_NO_PAD.encode(ed_seed),
        &URL_SAFE_NO_PAD.encode(ml_seed),
    )
    .unwrap();
    let id_hkdf_a = HybridIdentity::from_seed(&ed_seed, &cfg_a);
    let id_hkdf_b = HybridIdentity::from_seed(&ed_seed, &cfg_b);

    assert_eq!(id_raw.ed_pub(), id_b64.ed_pub());
    assert_eq!(id_raw.mldsa_pub(), id_b64.mldsa_pub());
    assert_eq!(id_raw.fingerprint(), fingerprint(id_raw.ed_pub(), id_raw.mldsa_pub()));
    assert_ne!(id_raw.ed_pub(), id_hkdf_a.ed_pub());
    assert_ne!(id_hkdf_a.ed_pub(), id_hkdf_b.ed_pub());
}

#[test]
fn dskey_unicast_isolates_recipients_preserves_group_ratchet_and_reports_keys_and_transport() {
    let cfg = NamespaceConfig::new("org.example.unicast/v1").unwrap();
    let secret = RoomSecret::from_bytes([0x5au8; 32].to_vec()).unwrap();
    let mut rng = DetRng(0x1234_5678_9abc_def0);
    let now_ms = 1_750_000_000_000u64;
    let now_s = now_ms / 1000;

    let id_a_root = HybridIdentity::from_key_seeds(&[0x01; 32], &[0x11; 32]).unwrap();
    let id_b_dev = HybridIdentity::generate(&mut rng, &cfg);
    let id_b_root = HybridIdentity::generate(&mut rng, &cfg);
    let req_b = id_b_dev.create_device_link_request(&cfg, "phone", &mut rng).unwrap();
    let cert_b = id_b_root
        .issue_delegation_cert(&cfg, &req_b, 1, now_s - 10, now_s + 3600, CAP_ALL, &mut rng)
        .unwrap();
    let id_b = id_b_dev.with_delegation(&cfg, cert_b).unwrap();
    let id_c = HybridIdentity::generate(&mut rng, &cfg);

    let pa = peer_id(0xaa);
    let pb = peer_id(0xbb);
    let pc = peer_id(0xcc);

    let mut a = RoomEngine::new(
        cfg.clone(), secret.clone(), pa.clone(), Some(id_a_root.clone()),
        IpPrivacy::WsOnly, false, RoomLimits::default(), now_ms, &mut rng,
    ).unwrap();
    let mut b = RoomEngine::new(
        cfg.clone(), secret.clone(), pb.clone(), Some(id_b.clone()),
        IpPrivacy::WsOnly, false, RoomLimits::default(), now_ms, &mut rng,
    ).unwrap();
    let mut c = RoomEngine::new(
        cfg.clone(), secret.clone(), pc.clone(), Some(id_c.clone()),
        IpPrivacy::WsOnly, false, RoomLimits::default(), now_ms, &mut rng,
    ).unwrap();

    let mut msgs = Vec::new();
    let mut bins = Vec::new();

    let c_a = a.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pb.clone(), pc.clone()] });
    let c_b = b.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pa.clone(), pc.clone()] });
    let c_c = c.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pa.clone(), pb.clone()] });

    let mut engs = [(pa.as_str(), &mut a), (pb.as_str(), &mut b), (pc.as_str(), &mut c)];
    route_cmds(&pa, c_a, &mut engs, now_ms, &mut rng, &mut msgs, &mut bins);
    route_cmds(&pb, c_b, &mut engs, now_ms, &mut rng, &mut msgs, &mut bins);
    route_cmds(&pc, c_c, &mut engs, now_ms, &mut rng, &mut msgs, &mut bins);

    // Item 6: verified peer public keys (direct + delegated root keys).
    let b_keys = engs[0].1.peer_public_keys(&pb).expect("B keys on A");
    assert_eq!(b_keys.ed_pub, URL_SAFE_NO_PAD.encode(id_b.ed_pub()));
    assert_eq!(b_keys.mldsa_pub, URL_SAFE_NO_PAD.encode(id_b.mldsa_pub()));
    assert_eq!(b_keys.root_ed_pub.as_deref(), Some(URL_SAFE_NO_PAD.encode(id_b_root.ed_pub()).as_str()));
    assert_eq!(b_keys.root_mldsa_pub.as_deref(), Some(URL_SAFE_NO_PAD.encode(id_b_root.mldsa_pub()).as_str()));

    let a_keys = engs[1].1.peer_public_keys(&pa).expect("A keys on B");
    assert_eq!(a_keys.ed_pub, URL_SAFE_NO_PAD.encode(id_a_root.ed_pub()));
    assert!(a_keys.root_ed_pub.is_none());

    // Item 10a: peer_transport reports signaling until DC opens.
    assert_eq!(engs[0].1.peer_transport(&pb), Some("signaling"));
    assert_eq!(engs[0].1.peer_transport(&peer_id(0xdd)), None);

    // Item 1: unicast JSON + large chunked binary strictly to B; C cannot decrypt dskey.
    let direct_cmds = engs[0].1.send_json_to(now_ms, &mut rng, &pb, json!({"dm": "secret-for-b"})).unwrap();
    // Attempt to feed raw dskey + data frames to C as well — C must NOT emit anything.
    for cmd in &direct_cmds {
        if let RoomCommand::SendWsSignal { payload, .. } = cmd {
            let out_c = engs[2].1.handle_input(now_ms, &mut rng, RoomInput::WsSignal { from: pa.clone(), payload: payload.clone() });
            assert!(!out_c.iter().any(|x| matches!(x, RoomCommand::EmitMessage { .. })));
        }
    }
    route_cmds(&pa, direct_cmds, &mut engs, now_ms, &mut rng, &mut msgs, &mut bins);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0], (pb.clone(), pa.clone(), json!({"dm": "secret-for-b"})));
    msgs.clear();

    // Unicast large binary (> 64 KiB, chunked via direct_reassembler).
    let large: Vec<u8> = (0..(70 * 1024)).map(|i| (i * 31 % 251) as u8).collect();
    let bin_cmds = engs[0].1.send_binary_to(now_ms, &mut rng, &pb, &large).unwrap();
    route_cmds(&pa, bin_cmds, &mut engs, now_ms, &mut rng, &mut msgs, &mut bins);
    assert_eq!(bins.len(), 1);
    assert_eq!(bins[0].0, pb);
    assert_eq!(bins[0].1, pa);
    assert_eq!(bins[0].2, large);
    bins.clear();

    // Verify unknown peer fails with PeerNotVerified.
    assert_eq!(
        engs[0].1.send_json_to(now_ms, &mut rng, &peer_id(0xee), json!({"x": 1})),
        Err(CoreError::PeerNotVerified)
    );

    // Send 4,200 direct frames to B and verify C's group skey still decrypts a broadcast cleanly.
    for i in 0..4200u32 {
        let _ = engs[0].1.send_json_to(now_ms, &mut rng, &pb, json!({"n": i})).unwrap();
    }
    let bcast = engs[0].1.handle_input(now_ms, &mut rng, RoomInput::SendJson { payload: json!({"all": true}) });
    route_cmds(&pa, bcast, &mut engs, now_ms, &mut rng, &mut msgs, &mut bins);
    assert!(msgs.iter().any(|(rx, from, v)| rx == &pb && from == &pa && v == &json!({"all": true})));
    assert!(msgs.iter().any(|(rx, from, v)| rx == &pc && from == &pa && v == &json!({"all": true})));

    // Depart B and confirm sending to B returns PeerNotVerified.
    let _ = engs[0].1.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pc.clone()] });
    let _ = engs[1].1.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pc.clone()] });
    assert_eq!(
        engs[0].1.send_json_to(now_ms, &mut rng, &pb, json!({"gone": true})),
        Err(CoreError::PeerNotVerified)
    );

    // Rejoin B (H2 regression): engine-global next_dskey_gen stays strictly above departed floor.
    let rej_a = engs[0].1.handle_input(now_ms + 1000, &mut rng, RoomInput::RosterUpdate { peers: vec![pb.clone(), pc.clone()] });
    let rej_b = engs[1].1.handle_input(now_ms + 1000, &mut rng, RoomInput::RosterUpdate { peers: vec![pa.clone(), pc.clone()] });
    route_cmds(&pa, rej_a, &mut engs, now_ms + 1000, &mut rng, &mut msgs, &mut bins);
    route_cmds(&pb, rej_b, &mut engs, now_ms + 1000, &mut rng, &mut msgs, &mut bins);
    msgs.clear();
    let after_rej = engs[0].1.send_json_to(now_ms + 1000, &mut rng, &pb, json!({"dm": "after-rejoin"})).unwrap();
    route_cmds(&pa, after_rej, &mut engs, now_ms + 1000, &mut rng, &mut msgs, &mut bins);
    assert!(msgs.iter().any(|(rx, from, v)| rx == &pb && from == &pa && v == &json!({"dm": "after-rejoin"})));

    // H1 regression: sending to a peer whose delegation just expired queues eviction & skey rotation commands.
    let exp_ms = (now_s + 3601) * 1000;
    assert_eq!(
        engs[0].1.send_json_to(exp_ms, &mut rng, &pb, json!({"expired": true})),
        Err(CoreError::PeerNotVerified)
    );
    let pending = engs[0].1.drain_pending_commands();
    assert!(pending.iter().any(|c| matches!(c, RoomCommand::EmitPeerLeft { peer_id } if peer_id == &pb)));
    assert!(pending.iter().any(|c| matches!(c, RoomCommand::SendWsSignal { to, .. } if to == &pc)));
}

#[test]
fn mailbox_cursor_export_import_and_item_metadata() {
    let cfg = NamespaceConfig::new("org.example.mbx/v1").unwrap();
    let secret = RoomSecret::from_bytes([0x33u8; 32].to_vec()).unwrap();
    let now_s = 1_750_000_000u64;
    let mut rng = DetRng(0xabc);

    let mut m1 = MailboxEngine::new(cfg.clone(), secret.clone(), MailboxRotation::DailyUtc { lookback_days: 2 });
    let dep1 = m1.build_deposit(now_s, &json!({"kind": "msg", "payload": {"id": 1}}).to_string(), &mut rng).unwrap();
    let dep2 = m1.build_deposit(now_s, &json!({"kind": "msg", "payload": {"id": 2}}).to_string(), &mut rng).unwrap();

    let items = m1.ingest_polled_items_for("ep0", &dep1.bucket, Some("10"), &[("10", &dep1.blob), ("20", &dep2.blob)]);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].bucket, dep1.bucket);
    assert_eq!(items[0].seq, "10");
    assert_eq!(items[1].seq, "20");

    // Stateless single-blob decrypt does not touch cursors.
    let opened = m1.open_blob_in_bucket(&dep1.bucket, &dep1.blob).unwrap();
    assert_eq!(opened["payload"]["id"], 1);

    // Export and restore cursors into a fresh MailboxEngine.
    let exported = m1.export_cursors_json().unwrap();
    let mut m2 = MailboxEngine::new(cfg, secret, MailboxRotation::DailyUtc { lookback_days: 2 });
    m2.import_cursors_json(&exported).unwrap();
    let target = m2.poll_targets_for("ep0", now_s).into_iter().find(|t| t.bucket == dep1.bucket).unwrap();
    assert_eq!(target.after_seq, "20");

    // Monotonic merge refuses moving cursor backwards.
    m2.set_cursor_for("ep0", &dep1.bucket, "5").unwrap();
    let target2 = m2.poll_targets_for("ep0", now_s).into_iter().find(|t| t.bucket == dep1.bucket).unwrap();
    assert_eq!(target2.after_seq, "20");
}

#[test]
fn shaped_unicast_delivers_only_to_target() {
    let cfg = NamespaceConfig::new("org.example.shaped/v1").unwrap();
    let secret = RoomSecret::from_bytes([0x77u8; 32].to_vec()).unwrap();
    let mut rng = DetRng(0x555);
    let now_ms = 1_750_000_000_000u64;

    let mut limits = RoomLimits::default();
    limits.cover_traffic = CoverTrafficConfig {
        enabled: true,
        shape_real_traffic: true,
        interval_ms: 100,
        jitter_ms: 0,
        ..CoverTrafficConfig::default()
    };

    let pa = peer_id(0x10);
    let pb = peer_id(0x20);
    let pc = peer_id(0x30);

    let mut a = RoomEngine::new(cfg.clone(), secret.clone(), pa.clone(), None, IpPrivacy::WsOnly, false, limits.clone(), now_ms, &mut rng).unwrap();
    let mut b = RoomEngine::new(cfg.clone(), secret.clone(), pb.clone(), None, IpPrivacy::WsOnly, false, limits.clone(), now_ms, &mut rng).unwrap();
    let mut c = RoomEngine::new(cfg, secret, pc.clone(), None, IpPrivacy::WsOnly, false, limits, now_ms, &mut rng).unwrap();

    let mut msgs = Vec::new();
    let mut bins = Vec::new();
    let c_a = a.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pb.clone(), pc.clone()] });
    let c_b = b.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pa.clone(), pc.clone()] });
    let c_c = c.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pa.clone(), pb.clone()] });
    let mut engs = [(pa.as_str(), &mut a), (pb.as_str(), &mut b), (pc.as_str(), &mut c)];
    route_cmds(&pa, c_a, &mut engs, now_ms, &mut rng, &mut msgs, &mut bins);
    route_cmds(&pb, c_b, &mut engs, now_ms, &mut rng, &mut msgs, &mut bins);
    route_cmds(&pc, c_c, &mut engs, now_ms, &mut rng, &mut msgs, &mut bins);

    let _ = engs[0].1.send_json_to(now_ms, &mut rng, &pb, json!({"only": "b"})).unwrap();
    let tick_cmds = engs[0].1.handle_input(now_ms + 200, &mut rng, RoomInput::TimerTick);
    route_cmds(&pa, tick_cmds, &mut engs, now_ms + 200, &mut rng, &mut msgs, &mut bins);
    assert_eq!(msgs, vec![(pb, pa, json!({"only": "b"}))]);
}
