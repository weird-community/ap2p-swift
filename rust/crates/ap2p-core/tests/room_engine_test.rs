use ap2p_core::config::{IpPrivacy, NamespaceConfig, RoomLimits};
use ap2p_core::derivations::RoomSecret;
use ap2p_core::identity::HybridIdentity;
use ap2p_core::room::{RoomCommand, RoomEngine, RoomInput};
use ap2p_core::EntropySource;
use serde_json::json;

struct DetRng(u64);
impl EntropySource for DetRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
    }
}

fn deliver_all(
    init: Vec<(String, RoomCommand)>,
    ana: &mut RoomEngine,
    bob: &mut RoomEngine,
    carol: &mut RoomEngine,
    now_ms: u64,
    rng: &mut DetRng,
) -> Vec<(String, RoomCommand)> {
    let id_a = ana.self_peer_id().to_string();
    let id_b = bob.self_peer_id().to_string();
    let id_c = carol.self_peer_id().to_string();
    let mut observed = Vec::new();
    let mut queue = init;
    while !queue.is_empty() {
        let batch = std::mem::take(&mut queue);
        for (sender, cmd) in batch {
            observed.push((sender.clone(), cmd.clone()));
            if let RoomCommand::SendWsSignal { to, payload } = cmd {
                let next = if to == id_a {
                    ana.handle_input(
                        now_ms,
                        rng,
                        RoomInput::WsSignal {
                            from: sender,
                            payload,
                        },
                    )
                } else if to == id_b {
                    bob.handle_input(
                        now_ms,
                        rng,
                        RoomInput::WsSignal {
                            from: sender,
                            payload,
                        },
                    )
                } else if to == id_c {
                    carol.handle_input(
                        now_ms,
                        rng,
                        RoomInput::WsSignal {
                            from: sender,
                            payload,
                        },
                    )
                } else {
                    Vec::new()
                };
                queue.extend(next.into_iter().map(|c| (to.clone(), c)));
            }
        }
    }
    observed
}

#[test]
fn three_peer_room_sender_keys_mixed_trusted_direct_and_turn_fallback() {
    let cfg = NamespaceConfig::new("sample-app/v1")
        .unwrap()
        .with_channel_label("sample-ch")
        .unwrap();
    let secret = RoomSecret::from_bytes(vec![0x42u8; 32]).unwrap();
    let mut rng = DetRng(99);

    let id_a = "0000000000000000000000000000000a";
    let id_b = "0000000000000000000000000000000b";
    let id_c = "0000000000000000000000000000000c";

    let ana_hid = HybridIdentity::generate(&mut rng, &cfg);
    let mut ana = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_a.to_string(),
        Some(ana_hid),
        IpPrivacy::TrustedDirect,
        true,
        RoomLimits::default(),
        1000,
        &mut rng,
    )
    .unwrap();
    let mut bob = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_b.to_string(),
        None,
        IpPrivacy::TrustedDirect,
        true,
        RoomLimits::default(),
        1000,
        &mut rng,
    )
    .unwrap();
    let mut carol = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_c.to_string(),
        None,
        IpPrivacy::TrustedDirect,
        false, // no TURN -> must fail closed to /ws
        RoomLimits::default(),
        1000,
        &mut rng,
    )
    .unwrap();

    let c1 = ana.handle_input(
        1000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_b.into(), id_c.into()],
        },
    );
    let c2 = bob.handle_input(
        1000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_a.into(), id_c.into()],
        },
    );
    let c3 = carol.handle_input(
        1000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_a.into(), id_b.into()],
        },
    );

    let mut init = Vec::new();
    init.extend(c1.into_iter().map(|c| (id_a.to_string(), c)));
    init.extend(c2.into_iter().map(|c| (id_b.to_string(), c)));
    init.extend(c3.into_iter().map(|c| (id_c.to_string(), c)));
    let obs = deliver_all(init, &mut ana, &mut bob, &mut carol, 1001, &mut rng);

    // Default-deny TrustedDirect: Carol (no TURN) never creates a PeerConnection.
    assert!(!obs
        .iter()
        .any(|(s, c)| s == id_c && matches!(c, RoomCommand::CreatePeerConnection { .. })));

    // Ana & Bob exchange encrypted data over Sender Keys.
    let send_cmds = ana.handle_input(
        1010,
        &mut rng,
        RoomInput::SendJson {
            payload: json!({ "msg": "hello room" }),
        },
    );
    let delivered = deliver_all(
        send_cmds
            .into_iter()
            .map(|c| (id_a.to_string(), c))
            .collect(),
        &mut ana,
        &mut bob,
        &mut carol,
        1011,
        &mut rng,
    );
    assert!(delivered
        .iter()
        .any(|(s, c)| s == id_b
            && matches!(c, RoomCommand::EmitMessage { from, .. } if from == id_a)));
    assert!(delivered
        .iter()
        .any(|(s, c)| s == id_c
            && matches!(c, RoomCommand::EmitMessage { from, .. } if from == id_a)));

    // Outbound host/srflx candidate for untrusted Bob is dropped by core firewall.
    let dropped_host = ana.handle_input(
        1020,
        &mut rng,
        RoomInput::LocalIceCandidate {
            peer_id: id_b.into(),
            candidate: Some("candidate:1 1 udp 2122260223 192.168.1.9 50000 typ host".into()),
            sdp_mid: Some("0".into()),
            sdp_mline_index: Some(0),
        },
    );
    assert!(dropped_host.is_empty());

    // Promote ONLY Bob to trusted direct; Carol stays behind relay_only/TURN.
    let promote = ana.handle_input(
        1030,
        &mut rng,
        RoomInput::SetPeerDirectTrust {
            peer_id: id_b.into(),
            trusted: true,
        },
    );
    assert!(promote.iter().any(|c| matches!(
        c,
        RoomCommand::CreatePeerConnection { peer_id, relay_only: false, channel_label, .. }
            if peer_id == id_b && channel_label == "sample-ch"
    )));
    assert!(!ana.peer_allow_direct(id_c));

    // When Carol departs, Ana rotates her Sender Key epoch automatically.
    let epoch_before = ana.current_skey_epoch();
    let leave = ana.handle_input(
        1040,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_b.into()],
        },
    );
    assert_ne!(ana.current_skey_epoch(), epoch_before);
    assert!(leave
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitPeerLeft { peer_id } if peer_id == id_c)));
}

#[test]
fn identity_rk_binding_and_departed_peer_replay_floor() {
    let cfg = NamespaceConfig::new("t101/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x77u8; 32]).unwrap();
    let mut rng = DetRng(12345);
    let id_a = "1000000000000000000000000000000a";
    let id_b = "2000000000000000000000000000000b";

    let ana_hid = HybridIdentity::generate(&mut rng, &cfg);
    let mut ana = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_a.to_string(),
        Some(ana_hid),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        1000,
        &mut rng,
    )
    .unwrap();
    let mut bob = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_b.to_string(),
        None,
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        1000,
        &mut rng,
    )
    .unwrap();

    let c_ana = ana.handle_input(
        1000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_b.into()],
        },
    );
    let c_bob = bob.handle_input(
        1000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_a.into()],
        },
    );
    let ana_hello = c_ana
        .iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
            _ => None,
        })
        .unwrap();
    let bob_hello = c_bob
        .iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
            _ => None,
        })
        .unwrap();

    // Feed hellos both ways.
    let ana_skey_cmds = ana.handle_input(
        1001,
        &mut rng,
        RoomInput::WsSignal {
            from: id_b.into(),
            payload: bob_hello,
        },
    );
    let ana_skey = ana_skey_cmds
        .iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
            _ => None,
        })
        .unwrap();
    let bob_after_hello = bob.handle_input(
        1001,
        &mut rng,
        RoomInput::WsSignal {
            from: id_a.into(),
            payload: ana_hello.clone(),
        },
    );
    assert!(bob_after_hello
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitPeerVerified { peer_id, identity: Some(_), .. } if peer_id == id_a)));
    bob.handle_input(
        1002,
        &mut rng,
        RoomInput::WsSignal {
            from: id_a.into(),
            payload: ana_skey.clone(),
        },
    );

    // Send a message from Ana -> Bob and verify Bob emits it.
    let ana_msg_cmds = ana.handle_input(
        1003,
        &mut rng,
        RoomInput::SendJson {
            payload: json!({ "msg": "once" }),
        },
    );
    let ana_msg = ana_msg_cmds
        .iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload.clone()),
            _ => None,
        })
        .unwrap();
    let delivered = bob.handle_input(
        1003,
        &mut rng,
        RoomInput::WsSignal {
            from: id_a.into(),
            payload: ana_msg.clone(),
        },
    );
    assert!(delivered.iter().any(|c| matches!(
        c,
        RoomCommand::EmitMessage { from, payload } if from == id_a && payload["msg"] == "once"
    )));

    // Relay drops Ana from roster, then re-adds Ana and replays hello + skey + msg.
    bob.handle_input(1010, &mut rng, RoomInput::RosterUpdate { peers: vec![] });
    bob.handle_input(
        1011,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_a.into()],
        },
    );
    assert!(bob
        .handle_input(
            1012,
            &mut rng,
            RoomInput::WsSignal {
                from: id_a.into(),
                payload: ana_hello.clone(),
            },
        )
        .is_empty());
    assert!(bob
        .handle_input(
            1013,
            &mut rng,
            RoomInput::WsSignal {
                from: id_a.into(),
                payload: ana_skey.clone(),
            },
        )
        .is_empty());
    assert!(bob
        .handle_input(
            1014,
            &mut rng,
            RoomInput::WsSignal {
                from: id_a.into(),
                payload: ana_msg.clone(),
            },
        )
        .is_empty());

    // TimerTick timeout after re-add must retain Ana's floor, and
    // flooding unverified fake peer IDs must not evict Ana's tombstone.
    bob.handle_input(20_000, &mut rng, RoomInput::TimerTick);
    for batch in 0..70u64 {
        let fakes: Vec<String> = (0..64)
            .map(|i| format!("fake-{batch}-{i}"))
            .collect();
        bob.handle_input(20_001 + batch * 2, &mut rng, RoomInput::RosterUpdate { peers: fakes });
        bob.handle_input(20_002 + batch * 2, &mut rng, RoomInput::RosterUpdate { peers: vec![] });
    }
    bob.handle_input(
        30_000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_a.into()],
        },
    );
    assert!(bob
        .handle_input(
            30_001,
            &mut rng,
            RoomInput::WsSignal {
                from: id_a.into(),
                payload: ana_hello.clone(),
            },
        )
        .is_empty());
    assert!(bob
        .handle_input(
            30_002,
            &mut rng,
            RoomInput::WsSignal {
                from: id_a.into(),
                payload: ana_skey.clone(),
            },
        )
        .is_empty());
    assert!(bob
        .handle_input(
            30_003,
            &mut rng,
            RoomInput::WsSignal {
                from: id_a.into(),
                payload: ana_msg,
            },
        )
        .is_empty());
}

#[test]
fn room_delegation_live_revocation_expiry_and_flood_immunity() {
    use ap2p_core::delegation::{CAP_ALL, CAP_SESSION};

    let cfg = NamespaceConfig::new("example/del-room-v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x55u8; 32]).unwrap();
    let mut rng = DetRng(4242);
    let now_s = 1_750_000_000u64;
    let now_ms = now_s * 1_000;
    let expires_s = now_s + 3_600;
    const ID_ROOT: &str = "11111111111111111111111111111111";
    const ID_DEV1: &str = "22222222222222222222222222222222";
    const ID_BOB: &str = "33333333333333333333333333333333";
    let id_root = ID_ROOT;
    let id_dev1 = ID_DEV1;
    let id_bob = ID_BOB;

    let root_id = HybridIdentity::generate(&mut rng, &cfg);
    let root_fp = root_id.fingerprint();
    let dev1_raw = HybridIdentity::generate(&mut rng, &cfg);
    let req1 = dev1_raw
        .create_device_link_request(&cfg, "phone", &mut rng)
        .unwrap();
    let cert1 = root_id
        .issue_delegation_cert(&cfg, &req1, 1, now_s, expires_s, CAP_ALL, &mut rng)
        .unwrap();
    let cert1_session_only = root_id
        .issue_delegation_cert(&cfg, &req1, 2, now_s, expires_s, CAP_SESSION, &mut rng)
        .unwrap();
    // RoomEngine rejects a CAP_SESSION-only delegated identity and an already-expired cert.
    assert!(RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_dev1.into(),
        Some(dev1_raw.clone().with_delegation(&cfg, cert1_session_only).unwrap()),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_ms,
        &mut rng,
    )
    .is_err());
    assert!(RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_dev1.into(),
        Some(dev1_raw.clone().with_delegation(&cfg, cert1.clone()).unwrap()),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        expires_s * 1_000,
        &mut rng,
    )
    .is_err());

    let dev1_del = dev1_raw.clone().with_delegation(&cfg, cert1).unwrap();
    let mut root_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_root.into(),
        Some(root_id.clone()),
        IpPrivacy::WsOnly,
        false,
        RoomLimits {
            max_frame_bytes: 8_192,
            ..RoomLimits::default()
        },
        now_ms,
        &mut rng,
    )
    .unwrap();
    let mut dev1_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_dev1.into(),
        Some(dev1_del),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_ms,
        &mut rng,
    )
    .unwrap();
    let mut bob_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_bob.into(),
        None,
        IpPrivacy::WsOnly,
        false,
        RoomLimits {
            max_frame_bytes: 8_192,
            ..RoomLimits::default()
        },
        now_ms,
        &mut rng,
    )
    .unwrap();

    // Connect all three peers pairwise over signaling frames.
    let mut r_cmds = root_eng.handle_input(
        now_ms,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_dev1.into(), id_bob.into()],
        },
    );
    let mut d_cmds = dev1_eng.handle_input(
        now_ms,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_root.into(), id_bob.into()],
        },
    );
    let mut b_cmds = bob_eng.handle_input(
        now_ms,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_root.into(), id_dev1.into()],
        },
    );
    let mut saw_delegated_on_bob = false;
    for _ in 0..8 {
        let mut next_r = Vec::new();
        let mut next_d = Vec::new();
        let mut next_b = Vec::new();
        for (from, cmds) in [(id_root, r_cmds), (id_dev1, d_cmds), (id_bob, b_cmds)] {
            for c in cmds {
                if let RoomCommand::EmitPeerVerified {
                    peer_id,
                    identity,
                    delegation,
                } = &c
                {
                    if from == id_bob && peer_id == id_dev1 {
                        assert_eq!(identity.as_ref(), Some(&root_fp));
                        assert_eq!(delegation.as_ref().unwrap().device_label, "phone");
                        saw_delegated_on_bob = true;
                    }
                }
                if let RoomCommand::SendWsSignal { to, payload } = c {
                    let inp = RoomInput::WsSignal {
                        from: from.into(),
                        payload,
                    };
                    match to.as_str() {
                        ID_ROOT => next_r.extend(root_eng.handle_input(now_ms, &mut rng, inp)),
                        ID_DEV1 => next_d.extend(dev1_eng.handle_input(now_ms, &mut rng, inp)),
                        ID_BOB => next_b.extend(bob_eng.handle_input(now_ms, &mut rng, inp)),
                        _ => {}
                    }
                }
            }
        }
        r_cmds = next_r;
        d_cmds = next_d;
        b_cmds = next_b;
        if r_cmds.is_empty() && d_cmds.is_empty() && b_cmds.is_empty() {
            break;
        }
    }
    assert!(saw_delegated_on_bob);
    let bob_epoch_before = bob_eng.current_skey_epoch();

    // Pin root_fp on Bob and flood 1,050 unpinned fake-root tombstones — must never evict root_fp or rotate skey.
    bob_eng.handle_input(
        now_ms + 1,
        &mut rng,
        RoomInput::PinRoot {
            root_fingerprint_hex: root_fp.hex.clone(),
        },
    );
    for i in 0..1_050u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[31] = 0xab;
        let fake_root = HybridIdentity::from_seed(&seed, &cfg);
        let tomb = fake_root
            .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 2, &mut rng)
            .unwrap();
        let fc = bob_eng.handle_input(
            now_ms + 2,
            &mut rng,
            RoomInput::IngestRevocation { tombstone: tomb },
        );
        assert!(fc
            .iter()
            .all(|c| !matches!(c, RoomCommand::EmitPeerLeft { .. })));
    }
    assert_eq!(bob_eng.current_skey_epoch(), bob_epoch_before);

    // Root broadcasts chunked revocation (max_frame_bytes = 8192 forces JSON chunking!).
    let rev = root_id
        .issue_revocation_tombstone(
            &cfg,
            1,
            now_s + 10,
            Some(dev1_raw.fingerprint().hex),
            Some(1),
            1,
            &mut rng,
        )
        .unwrap();
    let rev_cmds = root_eng.handle_input(
        now_ms + 10_000,
        &mut rng,
        RoomInput::SendRevocation { tombstone: rev },
    );
    let mut bob_rev_cmds = Vec::new();
    for c in rev_cmds {
        if let RoomCommand::SendWsSignal { to, payload } = c {
            if to == id_bob {
                bob_rev_cmds.extend(bob_eng.handle_input(
                    now_ms + 10_001,
                    &mut rng,
                    RoomInput::WsSignal {
                        from: id_root.into(),
                        payload,
                    },
                ));
            }
        }
    }
    assert!(bob_rev_cmds
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitIdentityRevoked { root, .. } if root == &root_fp)));
    assert!(bob_rev_cmds
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitPeerLeft { peer_id } if peer_id == id_dev1)));
    assert_ne!(bob_eng.current_skey_epoch(), bob_epoch_before);

    // Revoked device attempting to downgrade to anonymous/standalone on the same peer_id is rejected!
    let mut anon_dev1 = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_dev1.into(),
        None,
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_ms + 20_000,
        &mut rng,
    )
    .unwrap();
    let anon_hello_cmds = anon_dev1.handle_input(
        now_ms + 20_000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_bob.into()],
        },
    );
    let anon_hello = anon_hello_cmds
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    bob_eng.handle_input(
        now_ms + 20_001,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_root.into(), id_dev1.into()],
        },
    );
    let rejoin_out = bob_eng.handle_input(
        now_ms + 20_002,
        &mut rng,
        RoomInput::WsSignal {
            from: id_dev1.into(),
            payload: anon_hello,
        },
    );
    assert!(rejoin_out
        .iter()
        .all(|c| !matches!(c, RoomCommand::EmitPeerVerified { .. })));

    // Expiry via TimerTick evicts a fresh delegated peer and rotates skey.
    let dev2_raw = HybridIdentity::generate(&mut rng, &cfg);
    let req2 = dev2_raw
        .create_device_link_request(&cfg, "laptop", &mut rng)
        .unwrap();
    let cert2 = root_id
        .issue_delegation_cert(&cfg, &req2, 5, now_s, expires_s, CAP_ALL, &mut rng)
        .unwrap();
    let dev2_del = dev2_raw.with_delegation(&cfg, cert2).unwrap();
    let id_dev2 = "44444444444444444444444444444444";
    let mut dev2_eng = RoomEngine::new(
        cfg,
        secret,
        id_dev2.into(),
        Some(dev2_del),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_ms,
        &mut rng,
    )
    .unwrap();
    let d2_hello = dev2_eng
        .handle_input(
            now_ms,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec![id_bob.into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    bob_eng.handle_input(
        now_ms + 30_000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_root.into(), id_dev2.into()],
        },
    );
    let v2 = bob_eng.handle_input(
        now_ms + 30_001,
        &mut rng,
        RoomInput::WsSignal {
            from: id_dev2.into(),
            payload: d2_hello,
        },
    );
    assert!(v2.iter().any(|c| matches!(
        c,
        RoomCommand::EmitPeerVerified { peer_id, identity, .. }
        if peer_id == id_dev2 && identity.as_ref() == Some(&root_fp)
    )));
    let epoch_pre_exp = bob_eng.current_skey_epoch();
    let exp_out = bob_eng.handle_input(expires_s * 1_000, &mut rng, RoomInput::TimerTick);
    assert!(exp_out
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitPeerLeft { peer_id } if peer_id == id_dev2)));
    assert_ne!(bob_eng.current_skey_epoch(), epoch_pre_exp);
}

#[test]
fn revocation_store_roundtrip_saturation_unknown_roots_and_session_recheck() {
    use ap2p_core::delegation::{
        validate_device_label, RevocationStore, CAP_ALL, MAX_SAFE_JSON_UINT,
    };
    use ap2p_core::sealed_state::SealedStateGuard;
    use ap2p_core::session::{PrivateBundle, Session};
    use base64::Engine as _;

    let cfg = NamespaceConfig::new("example/delegation-regress-v1").unwrap();
    let mut rng = DetRng(9090);
    let now_s = 1_750_000_000u64;

    // Bidi/zero-width/tag device labels rejected.
    assert!(validate_device_label("Laptop 2"));
    assert!(!validate_device_label("bad\u{202E}txt"));
    assert!(!validate_device_label("bad\u{200B}txt"));
    assert!(!validate_device_label("bad\u{FEFF}txt"));
    assert!(!validate_device_label("bad\u{061C}txt"));
    assert!(!validate_device_label("bad\u{00AD}txt"));
    assert!(!validate_device_label("bad\u{180E}txt"));
    assert!(!validate_device_label("bad\u{E0001}txt"));

    // > 2^53 - 1 rejected on issuance.
    let root = HybridIdentity::generate(&mut rng, &cfg);
    let root_fp = root.fingerprint();
    let dev = HybridIdentity::generate(&mut rng, &cfg);
    let req = dev
        .create_device_link_request(&cfg, "phone", &mut rng)
        .unwrap();
    assert!(root
        .issue_delegation_cert(&cfg, &req, MAX_SAFE_JSON_UINT + 1, now_s, now_s + 100, CAP_ALL, &mut rng)
        .is_err());
    assert!(root
        .issue_revocation_tombstone(&cfg, MAX_SAFE_JSON_UINT + 1, now_s, None, None, 2, &mut rng)
        .is_err());

    // 514-tombstone sequence round-trips cleanly and saturates fail-closed (pinned root).
    let mut store = RevocationStore::new();
    store.pin_root(&root_fp.hex).unwrap();
    let floor_1000 = root
        .issue_revocation_tombstone(&cfg, 1, now_s, None, None, 1000, &mut rng)
        .unwrap();
    assert!(store.ingest(&cfg, &floor_1000).unwrap());
    for i in 1..=256u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[30] = 0x55;
        let d = HybridIdentity::from_seed(&seed, &cfg);
        let t = root
            .issue_revocation_tombstone(
                &cfg,
                1 + i,
                now_s,
                Some(d.fingerprint().hex),
                Some(i),
                1,
                &mut rng,
            )
            .unwrap();
        let _ = store.ingest(&cfg, &t).unwrap();
    }
    for j in 0..256u64 {
        let t = root
            .issue_revocation_tombstone(&cfg, 300 + j, now_s, None, Some(1000 + j), 1, &mut rng)
            .unwrap();
        let _ = store.ingest(&cfg, &t).unwrap();
    }
    let floor_1001 = root
        .issue_revocation_tombstone(&cfg, 600, now_s, None, None, 1001, &mut rng)
        .unwrap();
    assert!(store.ingest(&cfg, &floor_1001).unwrap());
    let serialized = store.to_json().unwrap();
    let reloaded = RevocationStore::from_json(&cfg, &serialized).unwrap();
    assert_eq!(reloaded.min_valid_serial(&root_fp.hex), 1001);

    // 257th distinct device marks root saturated (fail closed).
    let extra_dev = HybridIdentity::generate(&mut rng, &cfg);
    let t_sat = root
        .issue_revocation_tombstone(
            &cfg,
            700,
            now_s,
            Some(extra_dev.fingerprint().hex),
            None,
            1001,
            &mut rng,
        )
        .unwrap();
    assert!(store.ingest(&cfg, &t_sat).unwrap());
    assert!(store.is_root_saturated(&root_fp.hex));
    assert!(store.is_delegation_fields_revoked(&root_fp.hex, &dev.fingerprint().hex, 999_999));
    let sat_reloaded = RevocationStore::from_json(&cfg, &store.to_json().unwrap()).unwrap();
    assert!(sat_reloaded.is_root_saturated(&root_fp.hex));

    // Unknown roots are silently ignored by ingest_tracked.
    let mut tracked_store = RevocationStore::new();
    let stranger = HybridIdentity::generate(&mut rng, &cfg);
    let st = stranger
        .issue_revocation_tombstone(&cfg, 1, now_s, None, None, 2, &mut rng)
        .unwrap();
    assert_eq!(tracked_store.ingest_tracked(&cfg, &st).unwrap(), false);
    assert_eq!(tracked_store.min_valid_serial(&stranger.fingerprint().hex), 1);

    // Room: unknown-root flood after eviction never un-revokes, and local expiry emits event.
    let secret = RoomSecret::from_bytes(vec![0x66u8; 32]).unwrap();
    let cert = root
        .issue_delegation_cert(&cfg, &req, 1, now_s, now_s + 60, CAP_ALL, &mut rng)
        .unwrap();
    let dev_del = dev.clone().with_delegation(&cfg, cert.clone()).unwrap();
    let mut dev_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        "22222222222222222222222222222222".into(),
        Some(dev_del),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    assert!(dev_eng.self_delegation_usable(now_s * 1_000));
    let inv_cmds = dev_eng.handle_input(
        (now_s + 60) * 1_000,
        &mut rng,
        RoomInput::SendJson {
            payload: json!({"x": 1}),
        },
    );
    assert!(inv_cmds.iter().any(|c| matches!(
        c,
        RoomCommand::EmitSelfDelegationInvalid { reason } if reason == "expired"
    )));
    assert!(!dev_eng.self_delegation_usable((now_s + 60) * 1_000));

    // Session post-handshake delegation re-check on seal_at / open_at / import_sealed_at.
    let bob_b = PrivateBundle::generate(&mut rng);
    let ana_b = PrivateBundle::generate(&mut rng);
    let ana_id = dev
        .clone()
        .with_delegation(&cfg, cert.clone())
        .unwrap()
        .sign_bundle(
            &cfg,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(ana_b.public_bundle(None).kx)
                .unwrap()
                .try_into()
                .unwrap(),
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(ana_b.public_bundle(None).xw)
                .unwrap()
                .try_into()
                .unwrap(),
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(ana_b.public_bundle(None).mk)
                .unwrap()
                .try_into()
                .unwrap(),
            &mut rng,
        )
        .unwrap();
    let bob_pub = bob_b.public_bundle(None);
    let mut ana = Session::begin_at(
        &cfg,
        &ana_b,
        Some(ana_id),
        &bob_pub,
        "ctx",
        Some(now_s),
        None,
        &mut rng,
    )
    .unwrap();
    let env1 = ana
        .seal_at(Some((&bob_pub, "ctx")), b"ok", Some(now_s), None, &mut rng)
        .unwrap();
    // Expired seal_at rejected.
    assert!(ana
        .seal_at(Some((&bob_pub, "ctx")), b"late", Some(now_s + 60), None, &mut rng)
        .is_err());
    let (mut bob, pt) =
        Session::accept_at(&cfg, &bob_b, None, &env1, "ctx", Some(now_s), None).unwrap();
    assert_eq!(pt, b"ok");
    bob.prepare_responder_turn(&mut rng).unwrap();
    let env2 = bob.seal_at(None, b"reply", Some(now_s), None, &mut rng).unwrap();
    let mut rev_store = RevocationStore::new();
    let rev_t = root
        .issue_revocation_tombstone(&cfg, 1, now_s + 5, None, Some(1), 1, &mut rng)
        .unwrap();
    rev_store.ingest(&cfg, &rev_t).unwrap();
    assert!(!bob.peer_delegation_valid(now_s + 5, Some(&rev_store)));
    assert_eq!(
        ana.open_at(&env2, Some(now_s + 5), Some(&rev_store), &mut rng),
        ap2p_core::OpenOutcome::Drop
    );
    let storage_key = [0x33u8; 32];
    let mut g = SealedStateGuard::new();
    let (blob, gen, tok) = bob.export_sealed(&storage_key, &mut g, &mut rng).unwrap();
    let exp = SealedStateGuard::with_expected(gen, tok);
    assert!(Session::import_sealed_at(
        &cfg,
        &storage_key,
        &blob,
        &exp,
        Some(now_s + 5),
        Some(&rev_store)
    )
    .is_err());
    assert!(Session::import_sealed_at(
        &cfg,
        &storage_key,
        &blob,
        &exp,
        Some(now_s + 60),
        None
    )
    .is_err());

    // Zero required_cap rejected.
    assert!(
        ap2p_core::delegation::verify_delegation_cert(&cfg, &cert, 0, Some(now_s), None).is_none()
    );

    // merge_from preserves both min_valid_serial witnesses and saturation across JSON round-trip.
    let mut floor_store = RevocationStore::new();
    let floor5 = root
        .issue_revocation_tombstone(&cfg, 900, now_s, None, None, 5, &mut rng)
        .unwrap();
    floor_store.ingest(&cfg, &floor5).unwrap();
    let mut merged = RevocationStore::new();
    merged.merge_from(&floor_store).unwrap();
    let merged_reloaded = RevocationStore::from_json(&cfg, &merged.to_json().unwrap()).unwrap();
    assert_eq!(merged_reloaded.min_valid_serial(&root_fp.hex), 5);
    assert!(merged_reloaded.is_delegation_fields_revoked(&root_fp.hex, &dev.fingerprint().hex, 4));

    let mut sat_merged = RevocationStore::new();
    sat_merged.merge_from(&store).unwrap();
    let sat_reloaded2 = RevocationStore::from_json(&cfg, &sat_merged.to_json().unwrap()).unwrap();
    assert!(sat_reloaded2.is_root_saturated(&root_fp.hex));

    // Serial saturation clears once floor advances past the highest overflowed serial.
    let sroot = HybridIdentity::generate(&mut rng, &cfg);
    let sroot_fp = sroot.fingerprint();
    let mut sstore = RevocationStore::new();
    sstore.pin_root(&sroot_fp.hex).unwrap();
    for s in 1..=257u64 {
        let t = sroot
            .issue_revocation_tombstone(&cfg, s, now_s, None, Some(s), 1, &mut rng)
            .unwrap();
        let _ = sstore.ingest(&cfg, &t).unwrap();
    }
    assert!(sstore.is_root_saturated(&sroot_fp.hex));
    let sstore_rt = RevocationStore::from_json(&cfg, &sstore.to_json().unwrap()).unwrap();
    assert!(sstore_rt.is_root_saturated(&sroot_fp.hex));
    let lift = sroot
        .issue_revocation_tombstone(&cfg, 500, now_s, None, None, 258, &mut rng)
        .unwrap();
    let mut sstore_lifted = sstore_rt;
    assert!(sstore_lifted.ingest(&cfg, &lift).unwrap());
    assert!(!sstore_lifted.is_root_saturated(&sroot_fp.hex));
    assert!(!sstore_lifted.is_delegation_fields_revoked(&sroot_fp.hex, &dev.fingerprint().hex, 258));
    assert!(sstore_lifted.is_delegation_fields_revoked(&sroot_fp.hex, &dev.fingerprint().hex, 257));

    // Auto-pin ring never consumes the user pin budget.
    let mut ap_store = RevocationStore::new();
    for i in 0..300u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[29] = 0x77;
        let id = HybridIdentity::from_seed(&seed, &cfg);
        ap_store.auto_pin_root(&id.fingerprint().hex).unwrap();
    }
    ap_store.pin_root(&root_fp.hex).unwrap();
    assert!(ap_store.is_pinned(&root_fp.hex));

    // Unpinned stored revocation entries are never evicted; unpinned roots cap at 16 tombstones.
    let mut cap_store = RevocationStore::new();
    let victim_root = HybridIdentity::generate(&mut rng, &cfg);
    let victim_fp = victim_root.fingerprint();
    let vt = victim_root
        .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 2, &mut rng)
        .unwrap();
    assert!(cap_store.ingest(&cfg, &vt).unwrap());
    for i in 0..16u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[27] = 0x99;
        let d = HybridIdentity::from_seed(&seed, &cfg);
        let jt = victim_root
            .issue_revocation_tombstone(
                &cfg,
                2 + i,
                now_s,
                Some(d.fingerprint().hex),
                None,
                2,
                &mut rng,
            )
            .unwrap();
        let res = cap_store.ingest(&cfg, &jt);
        if i == 15 {
            assert!(res.unwrap());
            assert!(cap_store.is_root_saturated(&victim_fp.hex));
        } else {
            assert!(res.unwrap());
        }
    }
    assert!(cap_store.is_root_saturated(&victim_fp.hex));
    // Unpinned root at 16 device tombstones can still add one pure floor-raise witness without saturating.
    let mut pf_store = RevocationStore::new();
    let pf_root = HybridIdentity::generate(&mut rng, &cfg);
    let pf_fp = pf_root.fingerprint();
    for i in 0..16u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[23] = 0xdd;
        let d = HybridIdentity::from_seed(&seed, &cfg);
        let t = pf_root
            .issue_revocation_tombstone(
                &cfg,
                1 + i,
                now_s,
                Some(d.fingerprint().hex),
                None,
                1,
                &mut rng,
            )
            .unwrap();
        assert!(pf_store.ingest(&cfg, &t).unwrap());
    }
    let pf_lift = pf_root
        .issue_revocation_tombstone(&cfg, 99, now_s, None, None, 10, &mut rng)
        .unwrap();
    assert!(pf_store.ingest(&cfg, &pf_lift).unwrap());
    assert!(!pf_store.is_root_saturated(&pf_fp.hex));
    assert_eq!(pf_store.min_valid_serial(&pf_fp.hex), 10);
    let mut unpinned_fill = RevocationStore::new();
    let early_root = HybridIdentity::generate(&mut rng, &cfg);
    let early_fp = early_root.fingerprint();
    let et = early_root
        .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 2, &mut rng)
        .unwrap();
    assert!(unpinned_fill.ingest(&cfg, &et).unwrap());
    for i in 0..1_023u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[28] = 0x88;
        let junk = HybridIdentity::from_seed(&seed, &cfg);
        let jt = junk
            .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 2, &mut rng)
            .unwrap();
        assert!(unpinned_fill.ingest(&cfg, &jt).unwrap());
    }
    let fresh_root = HybridIdentity::generate(&mut rng, &cfg);
    let fresh_fp = fresh_root.fingerprint();
    let ft = fresh_root
        .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 2, &mut rng)
        .unwrap();
    assert!(unpinned_fill.ingest(&cfg, &ft).is_err());
    assert!(!unpinned_fill.is_root_saturated(&fresh_fp.hex));
    assert_eq!(unpinned_fill.min_valid_serial(&early_fp.hex), 2);
    let _ = RevocationStore::from_json(&cfg, &unpinned_fill.to_json().unwrap()).unwrap();
    // Pinned roots retain capacity even when the unpinned budget is full.
    let pinned_root = HybridIdentity::generate(&mut rng, &cfg);
    let pinned_fp = pinned_root.fingerprint();
    unpinned_fill.pin_root(&pinned_fp.hex).unwrap();
    let pt = pinned_root
        .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 2, &mut rng)
        .unwrap();
    assert!(unpinned_fill.ingest(&cfg, &pt).unwrap());
    assert_eq!(unpinned_fill.min_valid_serial(&pinned_fp.hex), 2);

    // Auto-pinned roots stay in the unpinned tombstone budget and cannot consume pinned reserve.
    let mut auto_fill = RevocationStore::new();
    let ap_attacker = HybridIdentity::generate(&mut rng, &cfg);
    let ap_fp = ap_attacker.fingerprint();
    auto_fill.auto_pin_root(&ap_fp.hex).unwrap();
    for i in 0..17u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[26] = 0xaa;
        let d = HybridIdentity::from_seed(&seed, &cfg);
        let at = ap_attacker
            .issue_revocation_tombstone(
                &cfg,
                1 + i,
                now_s,
                Some(d.fingerprint().hex),
                None,
                1,
                &mut rng,
            )
            .unwrap();
        let res = auto_fill.ingest(&cfg, &at);
        if i == 16 {
            assert!(res.unwrap());
            assert!(auto_fill.is_root_saturated(&ap_fp.hex));
        } else {
            assert!(res.unwrap());
        }
    }
    // 64 unpinned roots x 16 tombstones fill unpinned budget; a 65th root saturates fail-closed.
    let mut tb_fill = RevocationStore::new();
    for r in 0..64u64 {
        let mut rseed = [0u8; 32];
        rseed[..8].copy_from_slice(&r.to_le_bytes());
        rseed[22] = 0xee;
        let rr = HybridIdentity::from_seed(&rseed, &cfg);
        for d in 0..16u64 {
            let mut dseed = [0u8; 32];
            dseed[..8].copy_from_slice(&r.to_le_bytes());
            dseed[8..16].copy_from_slice(&d.to_le_bytes());
            dseed[21] = 0xef;
            let dd = HybridIdentity::from_seed(&dseed, &cfg);
            let t = rr
                .issue_revocation_tombstone(
                    &cfg,
                    1 + d,
                    now_s,
                    Some(dd.fingerprint().hex),
                    None,
                    1,
                    &mut rng,
                )
                .unwrap();
            assert!(tb_fill.ingest(&cfg, &t).unwrap());
        }
    }
    let off_root = HybridIdentity::generate(&mut rng, &cfg);
    let off_fp = off_root.fingerprint();
    let off_dev = HybridIdentity::generate(&mut rng, &cfg);
    let off_t = off_root
        .issue_revocation_tombstone(
            &cfg,
            1,
            now_s,
            Some(off_dev.fingerprint().hex),
            Some(1),
            1,
            &mut rng,
        )
        .unwrap();
    assert!(tb_fill.ingest(&cfg, &off_t).unwrap());
    assert!(tb_fill.is_root_saturated(&off_fp.hex));
    let tb_rt = RevocationStore::from_json(&cfg, &tb_fill.to_json().unwrap()).unwrap();
    assert!(tb_rt.is_root_saturated(&off_fp.hex));
    // local_root + 1,024 unpinned entries reload cleanly and keep local_root tracked.
    let mut lr_store = unpinned_fill.clone();
    let local_id = HybridIdentity::generate(&mut rng, &cfg);
    let local_fp = local_id.fingerprint();
    lr_store.set_local_root(&local_fp.hex).unwrap();
    let local_t = local_id
        .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 2, &mut rng)
        .unwrap();
    assert!(lr_store.ingest(&cfg, &local_t).unwrap());
    let lr_rt = RevocationStore::from_json(&cfg, &lr_store.to_json().unwrap()).unwrap();
    assert!(lr_rt.is_pinned_or_local(&local_fp.hex));
    assert!(lr_rt.is_tracked_root(&local_fp.hex));
    assert_eq!(lr_rt.min_valid_serial(&local_fp.hex), 2);
    // Merging a store with 256 pins into one holding a different 256th pin skips overflow pin and merges entries.
    let mut pins_a = RevocationStore::new();
    let mut pins_b = RevocationStore::new();
    for i in 0..255u64 {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&i.to_le_bytes());
        s[20] = 0xab;
        let h = HybridIdentity::from_seed(&s, &cfg).fingerprint().hex;
        pins_a.pin_root(&h).unwrap();
        pins_b.pin_root(&h).unwrap();
    }
    let pa_extra = HybridIdentity::generate(&mut rng, &cfg);
    let pb_extra = HybridIdentity::generate(&mut rng, &cfg);
    pins_a.pin_root(&pa_extra.fingerprint().hex).unwrap();
    pins_b.pin_root(&pb_extra.fingerprint().hex).unwrap();
    let pb_t = pb_extra
        .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 3, &mut rng)
        .unwrap();
    assert!(pins_b.ingest(&cfg, &pb_t).unwrap());
    pins_a.merge_from(&pins_b).unwrap();
    assert_eq!(pins_a.min_valid_serial(&pb_extra.fingerprint().hex), 3);
    // Demoting a pinned root preserves reloadability and still allows floor raises.
    let mut demote_store = RevocationStore::new();
    let dm_root = HybridIdentity::generate(&mut rng, &cfg);
    let dm_fp = dm_root.fingerprint();
    demote_store.pin_root(&dm_fp.hex).unwrap();
    for i in 0..18u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[25] = 0xbb;
        let d = HybridIdentity::from_seed(&seed, &cfg);
        let dt = dm_root
            .issue_revocation_tombstone(
                &cfg,
                1 + i,
                now_s,
                Some(d.fingerprint().hex),
                None,
                1,
                &mut rng,
            )
            .unwrap();
        assert!(demote_store.ingest(&cfg, &dt).unwrap());
    }
    demote_store.unpin_root(&dm_fp.hex);
    let dm_lift = dm_root
        .issue_revocation_tombstone(&cfg, 99, now_s, None, None, 50, &mut rng)
        .unwrap();
    assert!(demote_store.ingest(&cfg, &dm_lift).unwrap());
    let dm_rt = RevocationStore::from_json(&cfg, &demote_store.to_json().unwrap()).unwrap();
    assert_eq!(dm_rt.min_valid_serial(&dm_fp.hex), 50);

    // Line and paragraph separators are rejected in device labels.
    assert!(!ap2p_core::delegation::validate_device_label("a\u{2028}b"));
    assert!(!ap2p_core::delegation::validate_device_label("a\u{2029}b"));

    // Live bare-root identity is tracked and its tombstone blocks a subsequent delegated hello.
    let bare_root = HybridIdentity::generate(&mut rng, &cfg);
    let bare_fp = bare_root.fingerprint();
    let d_under_bare = HybridIdentity::generate(&mut rng, &cfg);
    let d_req = d_under_bare
        .create_device_link_request(&cfg, "tablet", &mut rng)
        .unwrap();
    let d_cert = bare_root
        .issue_delegation_cert(&cfg, &d_req, 1, now_s, now_s + 300, CAP_ALL, &mut rng)
        .unwrap();
    let d_id = d_under_bare.with_delegation(&cfg, d_cert).unwrap();
    let id_obs = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let id_bare = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let id_del = "cccccccccccccccccccccccccccccccc";
    let mut obs_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_obs.into(),
        None,
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let mut bare_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_bare.into(),
        Some(bare_root.clone()),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let bare_hello = bare_eng
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec![id_obs.into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    let obs_hello = obs_eng
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec![id_bare.into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    let obs_v = obs_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: id_bare.into(),
            payload: bare_hello,
        },
    );
    assert!(obs_v.iter().any(|c| matches!(
        c,
        RoomCommand::EmitPeerVerified { peer_id, identity, .. }
        if peer_id == id_bare && identity.as_ref() == Some(&bare_fp)
    )));
    for c in bare_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: id_obs.into(),
            payload: obs_hello,
        },
    ) {
        if let RoomCommand::SendWsSignal { to, payload } = c {
            if to == id_obs {
                let _ = obs_eng.handle_input(
                    now_s * 1_000,
                    &mut rng,
                    RoomInput::WsSignal {
                        from: id_bare.into(),
                        payload,
                    },
                );
            }
        }
    }
    let btomb = bare_root
        .issue_revocation_tombstone(&cfg, 1, now_s + 1, None, Some(1), 2, &mut rng)
        .unwrap();
    for c in bare_eng.send_revocation((now_s + 1) * 1_000, &mut rng, btomb).unwrap() {
        if let RoomCommand::SendWsSignal { to, payload } = c {
            if to == id_obs {
                let _ = obs_eng.handle_input(
                    (now_s + 1) * 1_000,
                    &mut rng,
                    RoomInput::WsSignal {
                        from: id_bare.into(),
                        payload,
                    },
                );
            }
        }
    }
    assert_eq!(obs_eng.revocations().min_valid_serial(&bare_fp.hex), 2);
    let mut del_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_del.into(),
        Some(d_id),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        (now_s + 2) * 1_000,
        &mut rng,
    )
    .unwrap();
    let del_hello = del_eng
        .handle_input(
            (now_s + 2) * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec![id_obs.into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    obs_eng.handle_input(
        (now_s + 2) * 1_000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec![id_bare.into(), id_del.into()],
        },
    );
    let del_v = obs_eng.handle_input(
        (now_s + 2) * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: id_del.into(),
            payload: del_hello,
        },
    );
    assert!(del_v.iter().all(|c| !matches!(c, RoomCommand::EmitPeerVerified { .. })));

    // Live delegated peer stays tracked even after 1,024 throwaway delegated hellos.
    let mut live_obs = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_obs.into(),
        None,
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let lr = HybridIdentity::generate(&mut rng, &cfg);
    let lr_fp = lr.fingerprint();
    let ld = HybridIdentity::generate(&mut rng, &cfg);
    let ld_fp = ld.fingerprint();
    let lreq = ld.create_device_link_request(&cfg, "phone", &mut rng).unwrap();
    let lcert = lr
        .issue_delegation_cert(&cfg, &lreq, 1, now_s, now_s + 300, CAP_ALL, &mut rng)
        .unwrap();
    let ldev = ld.with_delegation(&cfg, lcert).unwrap();
    let mut ldev_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_del.into(),
        Some(ldev),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let lhello = ldev_eng
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec![id_obs.into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    let lobs_hello = live_obs
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec![id_del.into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    let _ = live_obs.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: id_del.into(),
            payload: lhello,
        },
    );
    let _ = ldev_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: id_obs.into(),
            payload: lobs_hello,
        },
    );
    // Pre-fill 1,020 observed roots, then run 10 live delegated hellos to cross MAX_UNPINNED_ROOTS (1,024).
    let mut pre_obs = RevocationStore::new();
    for i in 0..1_020u64 {
        pre_obs
            .observe_root(&format!("{:064x}", i + 10_000))
            .unwrap();
    }
    live_obs
        .sync_from_revocations(now_s * 1_000, &mut rng, &pre_obs)
        .unwrap();
    for i in 0..10u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[27] = 0x99;
        let fr = HybridIdentity::from_seed(&seed, &cfg);
        let fd = HybridIdentity::generate(&mut rng, &cfg);
        let freq = fd.create_device_link_request(&cfg, "x", &mut rng).unwrap();
        let fcert = fr
            .issue_delegation_cert(&cfg, &freq, 1, now_s, now_s + 300, CAP_ALL, &mut rng)
            .unwrap();
        let fdev = fd.with_delegation(&cfg, fcert).unwrap();
        let fpid = format!("{:032x}", i + 100);
        let mut feng = RoomEngine::new(
            cfg.clone(),
            secret.clone(),
            fpid.clone(),
            Some(fdev),
            IpPrivacy::WsOnly,
            false,
            RoomLimits::default(),
            now_s * 1_000,
            &mut rng,
        )
        .unwrap();
        let fhello = feng
            .handle_input(
                now_s * 1_000,
                &mut rng,
                RoomInput::RosterUpdate {
                    peers: vec![id_obs.into()],
                },
            )
            .into_iter()
            .find_map(|c| match c {
                RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                _ => None,
            })
            .unwrap();
        live_obs.handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec![id_del.into(), fpid.clone()],
            },
        );
        let _ = live_obs.handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::WsSignal {
                from: fpid,
                payload: fhello,
            },
        );
    }
    assert!(live_obs.revocations().is_tracked_root(&lr_fp.hex));
    let ltomb = lr
        .issue_revocation_tombstone(&cfg, 1, now_s + 1, Some(ld_fp.hex), Some(1), 1, &mut rng)
        .unwrap();
    let mut lroot_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_bare.into(),
        Some(lr),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let lrhello = lroot_eng
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec![id_obs.into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    let lobs_h2 = live_obs
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec![id_del.into(), id_bare.into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { to, payload } if to == id_bare => Some(payload),
            _ => None,
        })
        .unwrap();
    let _ = live_obs.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: id_bare.into(),
            payload: lrhello,
        },
    );
    for c in lroot_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: id_obs.into(),
            payload: lobs_h2,
        },
    ) {
        if let RoomCommand::SendWsSignal { to, payload } = c {
            if to == id_obs {
                let _ = live_obs.handle_input(
                    now_s * 1_000,
                    &mut rng,
                    RoomInput::WsSignal {
                        from: id_bare.into(),
                        payload,
                    },
                );
            }
        }
    }
    let mut evict_out = Vec::new();
    for c in lroot_eng.send_revocation((now_s + 1) * 1_000, &mut rng, ltomb).unwrap() {
        if let RoomCommand::SendWsSignal { to, payload } = c {
            if to == id_obs {
                evict_out.extend(live_obs.handle_input(
                    (now_s + 1) * 1_000,
                    &mut rng,
                    RoomInput::WsSignal {
                        from: id_bare.into(),
                        payload,
                    },
                ));
            }
        }
    }
    assert!(evict_out
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitIdentityRevoked { root, .. } if root == &lr_fp)));
    assert!(evict_out
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitPeerLeft { peer_id } if peer_id == id_del)));

    // Verify local_root propagation, fail-closed eviction at cap, and peer-cap displacement.
    let mut cap_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        "00000000000000000000000000000099".into(),
        None,
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let mut prefill = RevocationStore::new();
    for i in 0..1_024u64 {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&i.to_le_bytes());
        seed[24] = 0xcc;
        let jr = HybridIdentity::from_seed(&seed, &cfg);
        let jt = jr
            .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 2, &mut rng)
            .unwrap();
        prefill.ingest(&cfg, &jt).unwrap();
    }
    cap_eng
        .import_revocations_from_store(now_s * 1_000, &mut rng, &prefill)
        .unwrap();
    let extra_r = HybridIdentity::generate(&mut rng, &cfg);
    let extra_t = extra_r
        .issue_revocation_tombstone(&cfg, 1, now_s, None, Some(1), 2, &mut rng)
        .unwrap();
    assert!(matches!(
        cap_eng.ingest_revocation(now_s * 1_000, &mut rng, extra_t),
        Err(ap2p_core::CoreError::PayloadTooLarge)
    ));
    // Revoked device under the 1,025th root is still blocked on hello via overflow ring.
    let extra_d = HybridIdentity::generate(&mut rng, &cfg);
    let extra_req = extra_d
        .create_device_link_request(&cfg, "watch", &mut rng)
        .unwrap();
    let extra_cert = extra_r
        .issue_delegation_cert(&cfg, &extra_req, 1, now_s, now_s + 300, CAP_ALL, &mut rng)
        .unwrap();
    let extra_id = extra_d.with_delegation(&cfg, extra_cert).unwrap();
    let mut extra_peer_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        "000000000000000000000000000000ab".into(),
        Some(extra_id),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let ep_hello = extra_peer_eng
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec!["00000000000000000000000000000099".into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    cap_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec!["000000000000000000000000000000ab".into()],
        },
    );
    let ep_cmds = cap_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: "000000000000000000000000000000ab".into(),
            payload: ep_hello,
        },
    );
    assert!(ep_cmds
        .iter()
        .all(|c| !matches!(c, RoomCommand::EmitPeerVerified { .. })));

    // At the 1,024 unpinned entry cap, an unpinned delegated root that never sent a tombstone
    // is refused on both verify_delegation_cert and room hello; a pinned delegated root is
    // accepted (positive control) and durably evicted on revocation.
    let gate_r = HybridIdentity::generate(&mut rng, &cfg);
    let gate_d = HybridIdentity::generate(&mut rng, &cfg);
    let gate_req = gate_d
        .create_device_link_request(&cfg, "kiosk", &mut rng)
        .unwrap();
    let gate_cert = gate_r
        .issue_delegation_cert(&cfg, &gate_req, 1, now_s, now_s + 300, CAP_ALL, &mut rng)
        .unwrap();
    assert!(ap2p_core::delegation::verify_delegation_cert(
        &cfg,
        &gate_cert,
        ap2p_core::delegation::CAP_ROOM,
        Some(now_s),
        Some(&prefill),
    )
    .is_none());
    let gate_id = gate_d.with_delegation(&cfg, gate_cert).unwrap();
    let gate_b = PrivateBundle::generate(&mut rng);
    let peer_b = PrivateBundle::generate(&mut rng);
    let gate_pub = gate_b.public_bundle(None);
    let peer_pub = peer_b.public_bundle(None);
    let gate_bid = gate_id
        .sign_bundle(
            &cfg,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&gate_pub.kx)
                .unwrap()
                .try_into()
                .unwrap(),
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&gate_pub.xw)
                .unwrap()
                .try_into()
                .unwrap(),
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&gate_pub.mk)
                .unwrap()
                .try_into()
                .unwrap(),
            &mut rng,
        )
        .unwrap();
    let mut gate_sess = Session::begin_at(
        &cfg,
        &gate_b,
        Some(gate_bid),
        &peer_pub,
        "ctx",
        Some(now_s),
        None,
        &mut rng,
    )
    .unwrap();
    let g_env1 = gate_sess
        .seal_at(Some((&peer_pub, "ctx")), b"hi", Some(now_s), None, &mut rng)
        .unwrap();
    let (peer_sess, _) =
        Session::accept_at(&cfg, &peer_b, None, &g_env1, "ctx", Some(now_s), None).unwrap();
    assert!(!peer_sess.peer_delegation_valid(now_s, Some(&prefill)));
    assert!(!gate_sess.peer_delegation_valid(now_s, Some(&prefill)));
    let mut gate_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        "000000000000000000000000000000ac".into(),
        Some(gate_id),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let gp_hello = gate_eng
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec!["00000000000000000000000000000099".into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    cap_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec!["000000000000000000000000000000ac".into()],
        },
    );
    let gp_cmds = cap_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: "000000000000000000000000000000ac".into(),
            payload: gp_hello,
        },
    );
    assert!(gp_cmds
        .iter()
        .all(|c| !matches!(c, RoomCommand::EmitPeerVerified { .. })));

    let live_r = HybridIdentity::generate(&mut rng, &cfg);
    cap_eng.pin_root(&live_r.fingerprint().hex).unwrap();
    let live_d = HybridIdentity::generate(&mut rng, &cfg);
    let live_req = live_d
        .create_device_link_request(&cfg, "phone", &mut rng)
        .unwrap();
    let live_cert = live_r
        .issue_delegation_cert(&cfg, &live_req, 1, now_s, now_s + 300, CAP_ALL, &mut rng)
        .unwrap();
    let live_id = live_d.with_delegation(&cfg, live_cert).unwrap();
    let mut live_peer_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        "000000000000000000000000000000aa".into(),
        Some(live_id),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let lp_hello = live_peer_eng
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec!["00000000000000000000000000000099".into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    cap_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: vec!["000000000000000000000000000000aa".into()],
        },
    );
    let lp_cmds = cap_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: "000000000000000000000000000000aa".into(),
            payload: lp_hello,
        },
    );
    assert!(lp_cmds
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitPeerVerified { peer_id, .. } if peer_id == "000000000000000000000000000000aa")));
    let live_t = live_r
        .issue_revocation_tombstone(&cfg, 1, now_s + 1, None, Some(1), 2, &mut rng)
        .unwrap();
    let ev_cmds = cap_eng
        .ingest_revocation((now_s + 1) * 1_000, &mut rng, live_t)
        .unwrap();
    assert!(ev_cmds
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitPeerLeft { peer_id } if peer_id == "000000000000000000000000000000aa")));

    // local_root propagates through merge_from without consuming pinned_roots.
    let lr_id = HybridIdentity::generate(&mut rng, &cfg);
    let lr_fp2 = lr_id.fingerprint();
    let lr_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        "000000000000000000000000000000bb".into(),
        Some(lr_id),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let mut shared_out = RevocationStore::new();
    lr_eng.export_revocations_into(&mut shared_out).unwrap();
    assert!(shared_out.is_pinned_or_local(&lr_fp2.hex));
    assert!(shared_out.pinned_roots().is_empty());

    // At MAX_VERIFIED_PEERS, only pinned/local_root/expected peers displace anonymous peers.
    let mut full_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        "ffffffffffffffffffffffffffffffff".into(),
        None,
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let anon_ids: Vec<String> = (0..256u64).map(|i| format!("{i:032x}")).collect();
    let mut active_roster: Vec<String> = Vec::new();
    for chunk in anon_ids.chunks(64) {
        active_roster.extend(chunk.iter().cloned());
        let _ = full_eng.handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: active_roster.clone(),
            },
        );
        for pid in chunk {
            let mut ae = RoomEngine::new(
                cfg.clone(),
                secret.clone(),
                pid.clone(),
                None,
                IpPrivacy::WsOnly,
                false,
                RoomLimits::default(),
                now_s * 1_000,
                &mut rng,
            )
            .unwrap();
            let ah = ae
                .handle_input(
                    now_s * 1_000,
                    &mut rng,
                    RoomInput::RosterUpdate {
                        peers: vec!["ffffffffffffffffffffffffffffffff".into()],
                    },
                )
                .into_iter()
                .find_map(|c| match c {
                    RoomCommand::SendWsSignal { payload, .. } => Some(payload),
                    _ => None,
                })
                .unwrap();
            let _ = full_eng.handle_input(
                now_s * 1_000,
                &mut rng,
                RoomInput::WsSignal {
                    from: pid.clone(),
                    payload: ah,
                },
            );
        }
    }
    assert_eq!(full_eng.verified_peers().len(), 256);
    let rand_id = HybridIdentity::generate(&mut rng, &cfg);
    let mut rand_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        "00000000000000000000000000001000".into(),
        Some(rand_id),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let rh = rand_eng
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec!["ffffffffffffffffffffffffffffffff".into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    active_roster.push("00000000000000000000000000001000".into());
    full_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: active_roster.clone(),
        },
    );
    let r_cmds = full_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: "00000000000000000000000000001000".into(),
            payload: rh,
        },
    );
    assert!(r_cmds
        .iter()
        .all(|c| !matches!(c, RoomCommand::EmitPeerVerified { .. })));

    let pin_id = HybridIdentity::generate(&mut rng, &cfg);
    let pin_fp2 = pin_id.fingerprint();
    full_eng.pin_root(&pin_fp2.hex).unwrap();
    let mut pin_eng = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        "00000000000000000000000000001001".into(),
        Some(pin_id),
        IpPrivacy::WsOnly,
        false,
        RoomLimits::default(),
        now_s * 1_000,
        &mut rng,
    )
    .unwrap();
    let ph = pin_eng
        .handle_input(
            now_s * 1_000,
            &mut rng,
            RoomInput::RosterUpdate {
                peers: vec!["ffffffffffffffffffffffffffffffff".into()],
            },
        )
        .into_iter()
        .find_map(|c| match c {
            RoomCommand::SendWsSignal { payload, .. } => Some(payload),
            _ => None,
        })
        .unwrap();
    active_roster.push("00000000000000000000000000001001".into());
    full_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::RosterUpdate {
            peers: active_roster.clone(),
        },
    );
    let p_cmds = full_eng.handle_input(
        now_s * 1_000,
        &mut rng,
        RoomInput::WsSignal {
            from: "00000000000000000000000000001001".into(),
            payload: ph,
        },
    );
    assert!(p_cmds
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitPeerLeft { .. })));
    assert!(p_cmds
        .iter()
        .any(|c| matches!(c, RoomCommand::EmitPeerVerified { peer_id, .. } if peer_id == "00000000000000000000000000001001")));
    let _ = secret;
}

#[test]
fn trusted_direct_single_pc_startup_neg_id_and_redundant_restart_suppression() {
    use ap2p_core::derivations::{derive_room_id, derive_sig_key};
    use ap2p_core::envelope::{open_control, JsonEnvelope};
    use ap2p_core::replay::ReplayWindow;

    let cfg = NamespaceConfig::new("org.example.rtc-fix/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x31u8; 32]).unwrap();
    let room_id = derive_room_id(&secret, &cfg);
    let mut rng = DetRng(2027);
    let id_a = "000000000000000000000000000000aa";
    let id_b = "000000000000000000000000000000bb";
    let sdp_offer = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 50000 typ host\r\n";
    let sdp_ans = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 50001 typ host\r\n";

    let mut a = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_a.into(),
        None,
        IpPrivacy::TrustedDirect,
        true,
        RoomLimits::default(),
        1000,
        &mut rng,
    )
    .unwrap();
    let mut b = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        id_b.into(),
        None,
        IpPrivacy::TrustedDirect,
        true,
        RoomLimits::default(),
        1000,
        &mut rng,
    )
    .unwrap();

    let mut obs = Vec::new();
    let mut q = Vec::new();
    for c in a.handle_input(1000, &mut rng, RoomInput::RosterUpdate { peers: vec![id_b.into()] }) {
        q.push((id_a.to_string(), c));
    }
    for c in b.handle_input(1000, &mut rng, RoomInput::RosterUpdate { peers: vec![id_a.into()] }) {
        q.push((id_b.to_string(), c));
    }
    while !q.is_empty() {
        let batch = std::mem::take(&mut q);
        for (sender, cmd) in batch {
            obs.push((sender.clone(), cmd.clone()));
            match cmd {
                RoomCommand::SendWsSignal { to, payload } => {
                    let target = if to == id_a { &mut a } else { &mut b };
                    for nc in target.handle_input(1001, &mut rng, RoomInput::WsSignal { from: sender, payload }) {
                        q.push((to.clone(), nc));
                    }
                }
                RoomCommand::EmitPeerVerified { peer_id, .. } => {
                    // Simulate SDK synchronously evaluating allowsDirect -> true.
                    let target = if sender == id_a { &mut a } else { &mut b };
                    for nc in target.handle_input(1001, &mut rng, RoomInput::SetPeerDirectTrust { peer_id, trusted: true }) {
                        q.push((sender.clone(), nc));
                    }
                }
                _ => {}
            }
        }
    }

    let a_creates: Vec<_> = obs
        .iter()
        .filter(|(s, c)| s == id_a && matches!(c, RoomCommand::CreatePeerConnection { .. }))
        .collect();
    let b_creates: Vec<_> = obs
        .iter()
        .filter(|(s, c)| s == id_b && matches!(c, RoomCommand::CreatePeerConnection { .. }))
        .collect();
    assert_eq!(a_creates.len(), 1, "offerer must create exactly 1 PC");
    assert_eq!(b_creates.len(), 1, "answerer must create exactly 1 PC");
    assert!(matches!(a_creates[0].1, RoomCommand::CreatePeerConnection { relay_only: false, .. }));
    assert!(matches!(b_creates[0].1, RoomCommand::CreatePeerConnection { relay_only: false, .. }));
    assert!(!obs.iter().any(|(_, c)| matches!(c, RoomCommand::ClosePeerConnection { .. })));

    // Offer #1 carries neg_id == 1.
    let offer1_wire = a
        .handle_input(1010, &mut rng, RoomInput::LocalOffer { peer_id: id_b.into(), sdp: sdp_offer.into() })
        .into_iter()
        .find_map(|c| match c { RoomCommand::SendWsSignal { payload, .. } => Some(payload), _ => None })
        .expect("offer1");
    let mut inspect_a = ReplayWindow::new();
    let k_a = derive_sig_key(&secret, &cfg, id_a).unwrap();
    let offer1_inner = open_control(&cfg, &room_id, id_a, id_b, &k_a, &JsonEnvelope::from_json_str(&offer1_wire).unwrap(), &mut inspect_a, 16).unwrap();
    assert_eq!(offer1_inner["neg_id"].as_u64(), Some(1));

    // Answer #1 carries neg_id == 1 and reuses answerer's virgin PC (zero closes).
    let b_ans_cmds = b.handle_input(1011, &mut rng, RoomInput::WsSignal { from: id_a.into(), payload: offer1_wire });
    assert!(!b_ans_cmds.iter().any(|c| matches!(c, RoomCommand::ClosePeerConnection { .. })));
    assert!(b_ans_cmds.iter().any(|c| matches!(c, RoomCommand::CreateAnswer { .. })));
    let ans1_wire = b
        .handle_input(1012, &mut rng, RoomInput::LocalAnswer { peer_id: id_a.into(), sdp: sdp_ans.into() })
        .into_iter()
        .find_map(|c| match c { RoomCommand::SendWsSignal { payload, .. } => Some(payload), _ => None })
        .expect("ans1");

    // Advance past dc_open_timeout_ms (10_000ms) without DcOpen -> watchdog closes PC #1 and starts neg_id == 2.
    let wd_cmds = a.handle_input(11_100, &mut rng, RoomInput::TimerTick);
    assert!(wd_cmds.iter().any(|c| matches!(c, RoomCommand::ClosePeerConnection { .. })));
    assert!(wd_cmds.iter().any(|c| matches!(c, RoomCommand::CreatePeerConnection { relay_only: false, .. })));
    assert!(wd_cmds.iter().any(|c| matches!(c, RoomCommand::CreateOffer { .. })));

    // Stale answer #1 (neg_id: 1) arriving during neg_id == 2 must be dropped!
    let stale_ans_cmds = a.handle_input(11_101, &mut rng, RoomInput::WsSignal { from: id_b.into(), payload: ans1_wire });
    assert!(stale_ans_cmds.is_empty(), "stale answer with old neg_id must be dropped");
}

#[test]
fn late_trust_promotion_ignores_redundant_restart_and_drops_stale_ice_and_answer() {
    let cfg = NamespaceConfig::new("org.example.rtc-late/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x55u8; 32]).unwrap();
    let mut rng = DetRng(2028);
    let id_a = "0000000000000000000000000000001a";
    let id_b = "0000000000000000000000000000002b";
    let sdp_offer = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 41885439 203.0.113.10 3478 typ relay raddr 0.0.0.0 rport 0\r\n";
    let sdp_ans = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 41885439 203.0.113.10 3479 typ relay raddr 0.0.0.0 rport 0\r\n";

    let mut a = RoomEngine::new(cfg.clone(), secret.clone(), id_a.into(), None, IpPrivacy::TrustedDirect, true, RoomLimits::default(), 1000, &mut rng).unwrap();
    let mut b = RoomEngine::new(cfg.clone(), secret.clone(), id_b.into(), None, IpPrivacy::TrustedDirect, true, RoomLimits::default(), 1000, &mut rng).unwrap();

    let mut q = Vec::new();
    for c in a.handle_input(1000, &mut rng, RoomInput::RosterUpdate { peers: vec![id_b.into()] }) {
        q.push((id_a.to_string(), c));
    }
    for c in b.handle_input(1000, &mut rng, RoomInput::RosterUpdate { peers: vec![id_a.into()] }) {
        q.push((id_b.to_string(), c));
    }
    while !q.is_empty() {
        let batch = std::mem::take(&mut q);
        for (sender, cmd) in batch {
            match cmd {
                RoomCommand::SendWsSignal { to, payload } => {
                    let target = if to == id_a { &mut a } else { &mut b };
                    for nc in target.handle_input(1001, &mut rng, RoomInput::WsSignal { from: sender, payload }) {
                        q.push((to.clone(), nc));
                    }
                }
                RoomCommand::EmitPeerVerified { peer_id, .. } => {
                    // Initial resolution: untrusted (relay_only = true).
                    let target = if sender == id_a { &mut a } else { &mut b };
                    for nc in target.handle_input(1001, &mut rng, RoomInput::SetPeerDirectTrust { peer_id, trusted: false }) {
                        q.push((sender.clone(), nc));
                    }
                }
                _ => {}
            }
        }
    }

    let offer1 = a.handle_input(1010, &mut rng, RoomInput::LocalOffer { peer_id: id_b.into(), sdp: sdp_offer.into() })
        .into_iter().find_map(|c| match c { RoomCommand::SendWsSignal { payload, .. } => Some(payload), _ => None }).unwrap();
    let _ = b.handle_input(1011, &mut rng, RoomInput::WsSignal { from: id_a.into(), payload: offer1 });
    let ans1 = b.handle_input(1012, &mut rng, RoomInput::LocalAnswer { peer_id: id_a.into(), sdp: sdp_ans.into() })
        .into_iter().find_map(|c| match c { RoomCommand::SendWsSignal { payload, .. } => Some(payload), _ => None }).unwrap();
    let ice1 = b.handle_input(1013, &mut rng, RoomInput::LocalIceCandidate {
        peer_id: id_a.into(),
        candidate: Some("candidate:3 1 udp 41885439 203.0.113.10 3479 typ relay raddr 0.0.0.0 rport 0".into()),
        sdp_mid: Some("0".into()),
        sdp_mline_index: Some(0),
    }).into_iter().find_map(|c| match c { RoomCommand::SendWsSignal { payload, .. } => Some(payload), _ => None }).unwrap();

    // Offerer promotes first (creates PC #2, neg_id == 2).
    let a_prom = a.handle_input(1020, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_b.into(), trusted: true });
    assert!(a_prom.iter().any(|c| matches!(c, RoomCommand::ClosePeerConnection { .. })));
    assert!(a_prom.iter().any(|c| matches!(c, RoomCommand::CreatePeerConnection { relay_only: false, .. })));

    // Answerer promotes right after and sends {"kind":"restart","ask":true,"relay_only":false}.
    let b_prom = b.handle_input(1021, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_a.into(), trusted: true });
    let ask_wire = b_prom.into_iter().find_map(|c| match c { RoomCommand::SendWsSignal { payload, .. } => Some(payload), _ => None }).expect("restart ask");

    // Offerer must IGNORE the redundant ask because it is already on relay_only == false!
    let a_after_ask = a.handle_input(1022, &mut rng, RoomInput::WsSignal { from: id_b.into(), payload: ask_wire });
    assert!(a_after_ask.is_empty(), "offerer must ignore redundant restart ask for matching policy");

    // Stale answer #1 and ICE #1 from neg_id == 1 must be dropped!
    assert!(a.handle_input(1023, &mut rng, RoomInput::WsSignal { from: id_b.into(), payload: ans1 }).is_empty());
    assert!(a.handle_input(1024, &mut rng, RoomInput::WsSignal { from: id_b.into(), payload: ice1 }).is_empty());
}

#[test]
fn trust_withdraw_and_regrant_without_turn_converges_both_roles() {
    let cfg = NamespaceConfig::new("org.example.rtc-retrust/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x66u8; 32]).unwrap();
    let mut rng = DetRng(2029);
    let sdp_offer = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n";
    let sdp_ans = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n";

    // x_is_offerer == true, then x_is_offerer == false
    for x_is_offerer in [true, false] {
        let id_x = if x_is_offerer { "0000000000000000000000000000001a" } else { "0000000000000000000000000000002b" };
        let id_y = if x_is_offerer { "0000000000000000000000000000002b" } else { "0000000000000000000000000000001a" };
        let mut x = RoomEngine::new(cfg.clone(), secret.clone(), id_x.into(), None, IpPrivacy::TrustedDirect, false, RoomLimits::default(), 1000, &mut rng).unwrap();
        let mut y = RoomEngine::new(cfg.clone(), secret.clone(), id_y.into(), None, IpPrivacy::TrustedDirect, false, RoomLimits::default(), 1000, &mut rng).unwrap();

        let mut q = Vec::new();
        for c in x.handle_input(1000, &mut rng, RoomInput::RosterUpdate { peers: vec![id_y.into()] }) {
            q.push((id_x.to_string(), c));
        }
        for c in y.handle_input(1000, &mut rng, RoomInput::RosterUpdate { peers: vec![id_x.into()] }) {
            q.push((id_y.to_string(), c));
        }
        let mut now = 1001u64;
        while !q.is_empty() {
            let batch = std::mem::take(&mut q);
            for (sender, cmd) in batch {
                match cmd {
                    RoomCommand::SendWsSignal { to, payload } => {
                        let target = if to == id_x { &mut x } else { &mut y };
                        for nc in target.handle_input(now, &mut rng, RoomInput::WsSignal { from: sender, payload }) {
                            q.push((to.clone(), nc));
                        }
                    }
                    RoomCommand::EmitPeerVerified { peer_id, .. } => {
                        let target = if sender == id_x { &mut x } else { &mut y };
                        for nc in target.handle_input(now, &mut rng, RoomInput::SetPeerDirectTrust { peer_id, trusted: true }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    RoomCommand::CreateOffer { peer_id } => {
                        let target = if sender == id_x { &mut x } else { &mut y };
                        for nc in target.handle_input(now, &mut rng, RoomInput::LocalOffer { peer_id, sdp: sdp_offer.into() }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    RoomCommand::CreateAnswer { peer_id, .. } => {
                        let target = if sender == id_x { &mut x } else { &mut y };
                        for nc in target.handle_input(now, &mut rng, RoomInput::LocalAnswer { peer_id, sdp: sdp_ans.into() }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    _ => {}
                }
            }
            now += 1;
        }
        let _ = x.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_y.into() });
        let _ = y.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_x.into() });
        assert_eq!(x.peer_transport(id_y), Some("direct_rtc"));
        assert_eq!(y.peer_transport(id_x), Some("direct_rtc"));

        // Withdraw trust on X at now + 100ms
        now += 100;
        let wd = x.handle_input(now, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_y.into(), trusted: false });
        assert!(wd.iter().any(|c| matches!(c, RoomCommand::ClosePeerConnection { .. })));
        assert_eq!(x.peer_transport(id_y), Some("signaling"));
        for c in wd {
            if let RoomCommand::SendWsSignal { to, payload } = c {
                assert_eq!(to, id_y);
                let y_wd = y.handle_input(now + 1, &mut rng, RoomInput::WsSignal { from: id_x.into(), payload });
                assert!(y_wd.iter().any(|cc| matches!(cc, RoomCommand::ClosePeerConnection { .. })));
                assert!(!y_wd.iter().any(|cc| matches!(cc, RoomCommand::CreateOffer { .. })), "must not recreate offer for relay_only ask without TURN");
                assert_eq!(y.peer_transport(id_x), Some("signaling"));
            }
        }
        if x_is_offerer {
            // Answerer observes DC close
            let _ = y.handle_input(now + 2, &mut rng, RoomInput::DcClosed { peer_id: id_x.into() });
            assert_eq!(y.peer_transport(id_x), Some("signaling"));
        }

        // Re-grant trust on X 700ms later -> must immediately re-negotiate without waiting 10s
        now += 700;
        let rg = x.handle_input(now, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_y.into(), trusted: true });
        for c in rg {
            q.push((id_x.to_string(), c));
        }
        let mut saw_offer = false;
        let mut saw_answer = false;
        while !q.is_empty() {
            let batch = std::mem::take(&mut q);
            for (sender, cmd) in batch {
                match cmd {
                    RoomCommand::SendWsSignal { to, payload } => {
                        let target = if to == id_x { &mut x } else { &mut y };
                        for nc in target.handle_input(now, &mut rng, RoomInput::WsSignal { from: sender, payload }) {
                            q.push((to.clone(), nc));
                        }
                    }
                    RoomCommand::CreateOffer { peer_id } => {
                        saw_offer = true;
                        let target = if sender == id_x { &mut x } else { &mut y };
                        for nc in target.handle_input(now, &mut rng, RoomInput::LocalOffer { peer_id, sdp: sdp_offer.into() }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    RoomCommand::CreateAnswer { peer_id, .. } => {
                        saw_answer = true;
                        let target = if sender == id_x { &mut x } else { &mut y };
                        for nc in target.handle_input(now, &mut rng, RoomInput::LocalAnswer { peer_id, sdp: sdp_ans.into() }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    _ => {}
                }
            }
            now += 1;
        }
        assert!(saw_offer && saw_answer, "x_is_offerer={x_is_offerer}: re-grant must renegotiate immediately");
        let _ = x.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_y.into() });
        let _ = y.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_x.into() });
        assert_eq!(x.peer_transport(id_y), Some("direct_rtc"));
        assert_eq!(y.peer_transport(id_x), Some("direct_rtc"));
    }
}

#[test]
fn restart_ask_cooldown_blocks_spam_and_fast_toggle_recovers() {
    let mut rng = DetRng(0xCAFE_BABE_1234_5678);
    let cfg = NamespaceConfig::new("org.example.restart-sec/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x42; 32]).unwrap();
    let sdp_offer = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n";
    let sdp_ans = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n";

    // id_offer < id_ans => id_offer is offerer, id_ans is answerer.
    let id_offer = "0000000000000000000000000000001a";
    let id_ans = "0000000000000000000000000000002b";
    let mut now = 10_000u64;
    let mut offerer = RoomEngine::new(
        cfg.clone(), secret.clone(), id_offer.into(), None,
        IpPrivacy::TrustedDirect, false, RoomLimits::default(), now, &mut rng,
    ).unwrap();
    let mut answerer = RoomEngine::new(
        cfg, secret, id_ans.into(), None,
        IpPrivacy::TrustedDirect, false, RoomLimits::default(), now, &mut rng,
    ).unwrap();

    let mut q: Vec<(String, RoomCommand)> = Vec::new();
    for c in offerer.handle_input(now, &mut rng, RoomInput::RosterUpdate { peers: vec![id_ans.into()] }) {
        q.push((id_offer.to_string(), c));
    }
    for c in answerer.handle_input(now, &mut rng, RoomInput::RosterUpdate { peers: vec![id_offer.into()] }) {
        q.push((id_ans.to_string(), c));
    }
    let pump = |now: &mut u64, rng: &mut DetRng, offerer: &mut RoomEngine, answerer: &mut RoomEngine, q: &mut Vec<(String, RoomCommand)>| -> (bool, bool) {
        let mut saw_offer = false;
        let mut saw_answer = false;
        while !q.is_empty() {
            let batch = std::mem::take(q);
            for (sender, cmd) in batch {
                match cmd {
                    RoomCommand::SendWsSignal { to, payload } => {
                        let target = if to == id_offer { &mut *offerer } else { &mut *answerer };
                        for nc in target.handle_input(*now, rng, RoomInput::WsSignal { from: sender, payload }) {
                            q.push((to.clone(), nc));
                        }
                    }
                    RoomCommand::EmitPeerVerified { peer_id, .. } => {
                        let target = if sender == id_offer { &mut *offerer } else { &mut *answerer };
                        for nc in target.handle_input(*now, rng, RoomInput::SetPeerDirectTrust { peer_id, trusted: true }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    RoomCommand::CreateOffer { peer_id } => {
                        saw_offer = true;
                        let target = if sender == id_offer { &mut *offerer } else { &mut *answerer };
                        for nc in target.handle_input(*now, rng, RoomInput::LocalOffer { peer_id, sdp: sdp_offer.into() }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    RoomCommand::CreateAnswer { peer_id, .. } => {
                        saw_answer = true;
                        let target = if sender == id_offer { &mut *offerer } else { &mut *answerer };
                        for nc in target.handle_input(*now, rng, RoomInput::LocalAnswer { peer_id, sdp: sdp_ans.into() }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    _ => {}
                }
            }
            *now += 1;
        }
        (saw_offer, saw_answer)
    };
    pump(&mut now, &mut rng, &mut offerer, &mut answerer, &mut q);

    // 1a) Fast withdraw -> re-grant within 100 ms (< 500 ms) recovers via next_retry_at_ms on TimerTick.
    let _ = offerer.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_ans.into() });
    let _ = answerer.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_offer.into() });
    now += 100;
    for c in answerer.handle_input(now, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: false }) {
        q.push((id_ans.to_string(), c));
    }
    pump(&mut now, &mut rng, &mut offerer, &mut answerer, &mut q);
    assert_eq!(offerer.peer_transport(id_ans), Some("signaling"));

    now += 100; // only 100 ms after withdraw
    for c in answerer.handle_input(now, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: true }) {
        q.push((id_ans.to_string(), c));
    }
    let (immediate_offer, _) = pump(&mut now, &mut rng, &mut offerer, &mut answerer, &mut q);
    assert!(!immediate_offer, "cooldown must still apply at +100 ms");

    // 1b) A subsequent withdraw before the scheduled retry fires cancels next_retry_at_ms.
    now += 100;
    for c in answerer.handle_input(now, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: false }) {
        q.push((id_ans.to_string(), c));
    }
    pump(&mut now, &mut rng, &mut offerer, &mut answerer, &mut q);
    now += 500;
    for c in offerer.handle_input(now, &mut rng, RoomInput::TimerTick) {
        q.push((id_offer.to_string(), c));
    }
    let (cancelled_offer, _) = pump(&mut now, &mut rng, &mut offerer, &mut answerer, &mut q);
    assert!(!cancelled_offer, "stale retry must be cancelled by subsequent withdraw");

    // 1c) Rapid re-grant 800 ms later (well inside 30s) must still recover immediately via the rolled-back fast slot.
    now += 800;
    for c in answerer.handle_input(now, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: true }) {
        q.push((id_ans.to_string(), c));
    }
    let (re_offer, re_answer) = pump(&mut now, &mut rng, &mut offerer, &mut answerer, &mut q);
    assert!(re_offer && re_answer, "rolled-back fast slot must allow recovery without wedging");
    let _ = offerer.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_ans.into() });
    let _ = answerer.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_offer.into() });
    assert_eq!(offerer.peer_transport(id_ans), Some("direct_rtc"));
    now += 31_000;
    for c in answerer.handle_input(now, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: false }) {
        q.push((id_ans.to_string(), c));
    }
    pump(&mut now, &mut rng, &mut offerer, &mut answerer, &mut q);
    now += 100;
    for c in answerer.handle_input(now, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: true }) {
        q.push((id_ans.to_string(), c));
    }
    let (imm2, _) = pump(&mut now, &mut rng, &mut offerer, &mut answerer, &mut q);
    assert!(!imm2);
    now += 500;
    for c in offerer.handle_input(now, &mut rng, RoomInput::TimerTick) {
        q.push((id_offer.to_string(), c));
    }
    let (tick_offer, tick_answer) = pump(&mut now, &mut rng, &mut offerer, &mut answerer, &mut q);
    assert!(tick_offer && tick_answer, "fast toggle must recover via TimerTick without wedging");
    let _ = offerer.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_ans.into() });
    let _ = answerer.handle_input(now, &mut rng, RoomInput::DcOpen { peer_id: id_offer.into() });
    assert_eq!(offerer.peer_transport(id_ans), Some("direct_rtc"));

    // 2) With TURN available: withdraw -> regrant at +1s uses the single fast slot and converges;
    //    a second toggle cycle 1s later is blocked by the full 30s restart_cooldown_ms.
    let mut now2 = 20_000u64;
    let cfg2 = NamespaceConfig::new("org.example.restart-turn/v1").unwrap();
    let sec2 = RoomSecret::from_bytes(vec![0x43; 32]).unwrap();
    let mut o2 = RoomEngine::new(
        cfg2.clone(), sec2.clone(), id_offer.into(), None,
        IpPrivacy::TrustedDirect, true, RoomLimits::default(), now2, &mut rng,
    ).unwrap();
    let mut a2 = RoomEngine::new(
        cfg2, sec2, id_ans.into(), None,
        IpPrivacy::TrustedDirect, true, RoomLimits::default(), now2, &mut rng,
    ).unwrap();
    let mut q2 = Vec::new();
    for c in o2.handle_input(now2, &mut rng, RoomInput::RosterUpdate { peers: vec![id_ans.into()] }) {
        q2.push((id_offer.to_string(), c));
    }
    for c in a2.handle_input(now2, &mut rng, RoomInput::RosterUpdate { peers: vec![id_offer.into()] }) {
        q2.push((id_ans.to_string(), c));
    }
    pump(&mut now2, &mut rng, &mut o2, &mut a2, &mut q2);
    let _ = o2.handle_input(now2, &mut rng, RoomInput::DcOpen { peer_id: id_ans.into() });
    let _ = a2.handle_input(now2, &mut rng, RoomInput::DcOpen { peer_id: id_offer.into() });

    let mut spam_q = Vec::new();
    for c in a2.handle_input(now2, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: false }) {
        spam_q.push((id_ans.to_string(), c));
    }
    let (first_restart, _) = pump(&mut now2, &mut rng, &mut o2, &mut a2, &mut spam_q);
    assert!(first_restart);
    let _ = o2.handle_input(now2, &mut rng, RoomInput::DcOpen { peer_id: id_ans.into() });
    let _ = a2.handle_input(now2, &mut rng, RoomInput::DcOpen { peer_id: id_offer.into() });
    assert_eq!(a2.peer_transport(id_offer), Some("relayed_rtc"));

    now2 += 1_000;
    for c in a2.handle_input(now2, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: true }) {
        spam_q.push((id_ans.to_string(), c));
    }
    let (fast_regrant, fast_regrant_ans) = pump(&mut now2, &mut rng, &mut o2, &mut a2, &mut spam_q);
    assert!(fast_regrant && fast_regrant_ans, "with-TURN re-grant must converge using the one-shot fast slot");
    let _ = o2.handle_input(now2, &mut rng, RoomInput::DcOpen { peer_id: id_ans.into() });
    let _ = a2.handle_input(now2, &mut rng, RoomInput::DcOpen { peer_id: id_offer.into() });
    assert_eq!(o2.peer_transport(id_ans), Some("direct_rtc"));

    // Second withdraw -> regrant 1 s later closes dead PC locally (agreeing on signaling) while deferring re-offer to cooldown.
    now2 += 1_000;
    for c in a2.handle_input(now2, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: false }) {
        spam_q.push((id_ans.to_string(), c));
    }
    let (spam_wd, _) = pump(&mut now2, &mut rng, &mut o2, &mut a2, &mut spam_q);
    assert!(!spam_wd, "second withdraw inside 30s must defer re-offer after fast slot is spent");
    assert_eq!(o2.peer_transport(id_ans), Some("signaling"), "offerer must close dead PC locally on policy mismatch");
    // Re-offer fires cleanly once full cooldown elapses (not preempted early).
    let early_turn_tick = o2.handle_input(now2 + 1_000, &mut rng, RoomInput::TimerTick);
    assert!(!early_turn_tick.iter().any(|c| matches!(c, RoomCommand::CreateOffer { .. })));
    let late_turn_tick = o2.handle_input(now2 + 30_000, &mut rng, RoomInput::TimerTick);
    assert!(late_turn_tick.iter().any(|c| matches!(c, RoomCommand::CreateOffer { .. })), "deferred re-offer must fire once full cooldown elapses");

    // 3) DcClosed backoff ladder must not be preempted by an ask 600 ms after a previous ask.
    let _ = o2.handle_input(now2, &mut rng, RoomInput::DcClosed { peer_id: id_ans.into() });
    let mut backoff_q = Vec::new();
    for c in a2.handle_input(now2 + 100, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: true }) {
        backoff_q.push((id_ans.to_string(), c));
    }
    let mut t_b = now2 + 100;
    let (preempted, _) = pump(&mut t_b, &mut rng, &mut o2, &mut a2, &mut backoff_q);
    assert!(!preempted, "ask during active DcClosed backoff must not preempt ladder");
    // Firing TimerTick at +600ms (before 2000ms ladder) must still emit zero offers.
    let early_tick = o2.handle_input(now2 + 600, &mut rng, RoomInput::TimerTick);
    assert!(!early_tick.iter().any(|c| matches!(c, RoomCommand::CreateOffer { .. })));

    // 4) Unanswered in-flight matching ask (before offer arrives at answerer) is ignored.
    let mut o3 = RoomEngine::new(
        NamespaceConfig::new("org.example.restart-unans/v1").unwrap(),
        RoomSecret::from_bytes(vec![0x44; 32]).unwrap(),
        id_offer.into(), None,
        IpPrivacy::TrustedDirect, true, RoomLimits::default(), 30_000, &mut rng,
    ).unwrap();
    let mut a3 = RoomEngine::new(
        NamespaceConfig::new("org.example.restart-unans/v1").unwrap(),
        RoomSecret::from_bytes(vec![0x44; 32]).unwrap(),
        id_ans.into(), None,
        IpPrivacy::TrustedDirect, true, RoomLimits::default(), 30_000, &mut rng,
    ).unwrap();
    let mut t3 = 30_000u64;
    let mut q3 = Vec::new();
    for c in o3.handle_input(t3, &mut rng, RoomInput::RosterUpdate { peers: vec![id_ans.into()] }) {
        q3.push((id_offer.to_string(), c));
    }
    for c in a3.handle_input(t3, &mut rng, RoomInput::RosterUpdate { peers: vec![id_offer.into()] }) {
        q3.push((id_ans.to_string(), c));
    }
    while !q3.is_empty() {
        let batch = std::mem::take(&mut q3);
        for (sender, cmd) in batch {
            match cmd {
                RoomCommand::SendWsSignal { to, payload } => {
                    let target = if to == id_offer { &mut o3 } else { &mut a3 };
                    for nc in target.handle_input(t3, &mut rng, RoomInput::WsSignal { from: sender, payload }) {
                        q3.push((to.clone(), nc));
                    }
                }
                RoomCommand::EmitPeerVerified { peer_id, .. } => {
                    let target = if sender == id_offer { &mut o3 } else { &mut a3 };
                    // Start untrusted on answerer, trusted on offerer; do not send LocalOffer.
                    let tr = sender == id_offer;
                    for nc in target.handle_input(t3, &mut rng, RoomInput::SetPeerDirectTrust { peer_id, trusted: tr }) {
                        q3.push((sender.clone(), nc));
                    }
                }
                _ => {}
            }
        }
        t3 += 1;
    }
    // Answerer now transitions false -> true and sends a matching relay_only:false ask (> 500 ms later)
    // without having dropped any offer. Offerer must ignore it as redundant.
    t3 += 2_000;
    let mut q4 = Vec::new();
    for c in a3.handle_input(t3, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: true }) {
        if let RoomCommand::SendWsSignal { payload, .. } = c {
            for nc in o3.handle_input(t3, &mut rng, RoomInput::WsSignal { from: id_ans.into(), payload }) {
                q4.push(nc);
            }
        }
    }
    assert!(!q4.iter().any(|c| matches!(c, RoomCommand::CreateOffer { .. })), "redundant matching unanswered ask must be ignored");

    // 5) Dead pending offer recovery via dropped_neg_id (no TURN): even on final ladder attempt,
    //    when answerer drops the offer and later grants trust, offerer immediately re-offers.
    let mut o4 = RoomEngine::new(
        NamespaceConfig::new("org.example.restart-dead/v1").unwrap(),
        RoomSecret::from_bytes(vec![0x45; 32]).unwrap(),
        id_offer.into(), None,
        IpPrivacy::TrustedDirect, false, RoomLimits::default(), 40_000, &mut rng,
    ).unwrap();
    let mut a4 = RoomEngine::new(
        NamespaceConfig::new("org.example.restart-dead/v1").unwrap(),
        RoomSecret::from_bytes(vec![0x45; 32]).unwrap(),
        id_ans.into(), None,
        IpPrivacy::TrustedDirect, false, RoomLimits::default(), 40_000, &mut rng,
    ).unwrap();
    let mut t4 = 40_000u64;
    let mut qd = Vec::new();
    for c in o4.handle_input(t4, &mut rng, RoomInput::RosterUpdate { peers: vec![id_ans.into()] }) {
        qd.push((id_offer.to_string(), c));
    }
    for c in a4.handle_input(t4, &mut rng, RoomInput::RosterUpdate { peers: vec![id_offer.into()] }) {
        qd.push((id_ans.to_string(), c));
    }
    let deliver_offer = |t: &mut u64, rng: &mut DetRng, o: &mut RoomEngine, a: &mut RoomEngine, q: &mut Vec<(String, RoomCommand)>| {
        while !q.is_empty() {
            let batch = std::mem::take(q);
            for (sender, cmd) in batch {
                match cmd {
                    RoomCommand::SendWsSignal { to, payload } => {
                        let target = if to == id_offer { &mut *o } else { &mut *a };
                        for nc in target.handle_input(*t, rng, RoomInput::WsSignal { from: sender, payload }) {
                            q.push((to.clone(), nc));
                        }
                    }
                    RoomCommand::EmitPeerVerified { peer_id, .. } => {
                        let target = if sender == id_offer { &mut *o } else { &mut *a };
                        let tr = sender == id_offer;
                        for nc in target.handle_input(*t, rng, RoomInput::SetPeerDirectTrust { peer_id, trusted: tr }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    RoomCommand::CreateOffer { peer_id } => {
                        let target = if sender == id_offer { &mut *o } else { &mut *a };
                        for nc in target.handle_input(*t, rng, RoomInput::LocalOffer { peer_id, sdp: sdp_offer.into() }) {
                            q.push((sender.clone(), nc));
                        }
                    }
                    _ => {}
                }
            }
            *t += 1;
        }
    };
    deliver_offer(&mut t4, &mut rng, &mut o4, &mut a4, &mut qd);
    // Cycle offerer through dc_open_timeout_ms + entire retry ladder so the final attempt is dead/pending.
    for step_ms in [10_100u64, 10_100, 2_100, 10_100, 5_100, 10_100, 8_100] {
        t4 += step_ms;
        for c in o4.handle_input(t4, &mut rng, RoomInput::TimerTick) {
            qd.push((id_offer.to_string(), c));
        }
        deliver_offer(&mut t4, &mut rng, &mut o4, &mut a4, &mut qd);
    }
    // Answerer now grants trust -> dropped_neg_id causes immediate re-offer and answer.
    t4 += 100;
    let mut recover_q = Vec::new();
    for c in a4.handle_input(t4, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: id_offer.into(), trusted: true }) {
        recover_q.push((id_ans.to_string(), c));
    }
    let (rec_offer, rec_ans) = pump(&mut t4, &mut rng, &mut o4, &mut a4, &mut recover_q);
    assert!(rec_offer && rec_ans, "dead pending offer on final ladder attempt must recover via dropped_neg_id");

    // 6) Dead pending offer recovery when TURN becomes available on untrusted answerer.
    let mut o5 = RoomEngine::new(
        NamespaceConfig::new("org.example.restart-turn-late/v1").unwrap(),
        RoomSecret::from_bytes(vec![0x46; 32]).unwrap(),
        id_offer.into(), None,
        IpPrivacy::TrustedDirect, false, RoomLimits::default(), 50_000, &mut rng,
    ).unwrap();
    let mut a5 = RoomEngine::new(
        NamespaceConfig::new("org.example.restart-turn-late/v1").unwrap(),
        RoomSecret::from_bytes(vec![0x46; 32]).unwrap(),
        id_ans.into(), None,
        IpPrivacy::TrustedDirect, false, RoomLimits::default(), 50_000, &mut rng,
    ).unwrap();
    let mut t5 = 50_000u64;
    let mut q5 = Vec::new();
    for c in o5.handle_input(t5, &mut rng, RoomInput::RosterUpdate { peers: vec![id_ans.into()] }) {
        q5.push((id_offer.to_string(), c));
    }
    for c in a5.handle_input(t5, &mut rng, RoomInput::RosterUpdate { peers: vec![id_offer.into()] }) {
        q5.push((id_ans.to_string(), c));
    }
    deliver_offer(&mut t5, &mut rng, &mut o5, &mut a5, &mut q5);
    for step_ms in [10_100u64, 10_100, 2_100, 10_100, 5_100, 10_100, 8_100] {
        t5 += step_ms;
        for c in o5.handle_input(t5, &mut rng, RoomInput::TimerTick) {
            q5.push((id_offer.to_string(), c));
        }
        deliver_offer(&mut t5, &mut rng, &mut o5, &mut a5, &mut q5);
    }
    // TURN arrives on offerer (after ladder is exhausted) and on answerer -> answerer sends
    // restart ask with dropped_neg_id and wakes offerer into a relay-only offer + answer.
    t5 += 100;
    let mut turn_q = Vec::new();
    for c in o5.handle_input(t5, &mut rng, RoomInput::SetHasTurnServers { available: true }) {
        turn_q.push((id_offer.to_string(), c));
    }
    for c in a5.handle_input(t5, &mut rng, RoomInput::SetHasTurnServers { available: true }) {
        turn_q.push((id_ans.to_string(), c));
    }
    let (turn_offer, turn_ans) = pump(&mut t5, &mut rng, &mut o5, &mut a5, &mut turn_q);
    assert!(turn_offer && turn_ans, "SetHasTurnServers(true) on answerer must recover dead pending offer via dropped_neg_id");
}
