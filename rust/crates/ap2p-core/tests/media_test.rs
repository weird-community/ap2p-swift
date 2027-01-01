use ap2p_core::delegation::{CAP_ALL, MAX_DELEGATION_CLOCK_SKEW_S};
use ap2p_core::media::{
    derive_media_epoch_key, encode_sframe_header, make_sframe_kid, member_media_commitment,
    SFrameReceiver, SFrameSender, MAX_ACTIVE_STREAM_SLOTS, MAX_MEDIA_FRAME_BYTES,
    MAX_MEDIA_RATCHET_SKIP, MAX_RETAINED_MEDIA_STEPS, MEDIA_PRIOR_EPOCH_GRACE_MS,
    MEDIA_REPLAY_WINDOW, SFRAME_CIPHER_SUITE_AES_256_GCM_SHA512_128,
};
use serde_json::json;
use ap2p_core::sender_key::{EphemeralRoomKem, InboundSenderKey, OutboundSenderKey};
use ap2p_core::{
    EntropySource, HybridIdentity, IpPrivacy, NamespaceConfig, RoomCommand, RoomEngine, RoomInput,
    RoomLimits, RoomSecret,
};

struct TestRng(u64);
impl EntropySource for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 32) as u8;
        }
    }
}

fn deliver_ws(
    src_id: &str,
    cmds: Vec<RoomCommand>,
    dst_id: &str,
    dst: &mut RoomEngine,
    now_ms: u64,
    rng: &mut dyn EntropySource,
) -> Vec<RoomCommand> {
    let mut out = Vec::new();
    for c in cmds {
        if let RoomCommand::SendWsSignal { to, payload } = c {
            if to == dst_id {
                out.extend(dst.handle_input(
                    now_ms,
                    rng,
                    RoomInput::WsSignal {
                        from: src_id.to_string(),
                        payload,
                    },
                ));
            }
        }
    }
    out
}

#[test]
fn sframe_replay_multi_slot_skip_and_non_mutation() {
    let cfg = NamespaceConfig::new("media-test/v1").unwrap();
    let mut rng = TestRng(7);
    let peer_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let kem = EphemeralRoomKem::generate(&mut rng);
    let commit = member_media_commitment(peer_a, kem.public_bytes(), None).unwrap();
    let skey = OutboundSenderKey::from_parts_with_gen([1, 2, 3, 4], 1, [0x11; 32], [0x22; 32], 0);
    let ek = derive_media_epoch_key(
        &cfg,
        "room-1",
        peer_a,
        skey.epoch(),
        skey.gen(),
        skey.spk(),
        &commit,
        skey.media_secret(),
    )
    .unwrap();

    let mut tx0 = SFrameSender::new(&ek, 0).unwrap();
    let mut tx1 = SFrameSender::new(&ek, 1).unwrap();
    let mut tx2 = SFrameSender::new(&ek, 2).unwrap();
    let mut rx = SFrameReceiver::new(peer_a).unwrap();
    assert!(rx.install_epoch(&ek, 1000, false).unwrap());

    // Multi-slot independence (audio=0, video=1, screen=2).
    let f0 = tx0.seal(b"audio-0", b"m0", 0).unwrap();
    let f1 = tx1.seal(b"video-0", b"m1", 0).unwrap();
    let f2 = tx2.seal(b"screen-0", b"m2", 0).unwrap();
    assert_eq!(rx.open(1000, &f0, b"m0", 0).as_deref(), Some(&b"audio-0"[..]));
    assert_eq!(rx.open(1000, &f1, b"m1", 0).as_deref(), Some(&b"video-0"[..]));
    assert_eq!(rx.open(1000, &f2, b"m2", 0).as_deref(), Some(&b"screen-0"[..]));

    // Unauthenticated huge-step / extra-slot frame must NOT allocate or advance state.
    let bad_kid = make_sframe_kid(skey.epoch(), MAX_MEDIA_RATCHET_SKIP + 10, 5).unwrap();
    let mut forged = encode_sframe_header(bad_kid, 1);
    forged.extend_from_slice(&[0u8; 24]);
    assert!(rx.open(1000, &forged, b"m", 0).is_none());

    for slot in 3..(MAX_ACTIVE_STREAM_SLOTS as u8 + 2) {
        let mut txs = SFrameSender::new(&ek, slot).unwrap();
        let fs = txs.seal(b"slot-frame", b"ms", 0).unwrap();
        let res = rx.open(1000, &fs, b"ms", 0);
        if slot < MAX_ACTIVE_STREAM_SLOTS as u8 {
            assert_eq!(res.as_deref(), Some(&b"slot-frame"[..]));
        } else {
            assert!(res.is_none());
        }
    }

    // Out-of-order replay window (512 packets).
    let mut frames = Vec::new();
    for i in 0..(MEDIA_REPLAY_WINDOW + 5) {
        frames.push(tx0.seal(format!("p-{i}").as_bytes(), b"m0", 0).unwrap());
    }
    // Open newest first, then oldest within window passes, outside window fails.
    let last_idx = frames.len() - 1;
    assert!(rx.open(1001, &frames[last_idx], b"m0", 0).is_some());
    assert!(rx.open(1001, &frames[last_idx], b"m0", 0).is_none()); // dup
    let in_win = last_idx - (MEDIA_REPLAY_WINDOW as usize - 1);
    assert!(rx.open(1001, &frames[in_win], b"m0", 0).is_some());
    let out_win = last_idx - MEDIA_REPLAY_WINDOW as usize;
    assert!(rx.open(1001, &frames[out_win], b"m0", 0).is_none());

    // Bounded step retention: advance MAX_RETAINED_MEDIA_STEPS + 1 steps on slot 0.
    let mut step_frames = Vec::new();
    for s in 1..=(MAX_RETAINED_MEDIA_STEPS + 2) {
        let _ = tx0.ratchet_forward().unwrap();
        step_frames.push(tx0.seal(format!("s-{s}").as_bytes(), b"m0", 0).unwrap());
    }
    assert!(rx.open(1002, step_frames.last().unwrap(), b"m0", 0).is_some());
    // Step 1 was evicted past MAX_RETAINED_MEDIA_STEPS.
    assert!(rx.open(1002, &step_frames[0], b"m0", 0).is_none());
}

#[test]
fn sframe_epoch_grace_vs_purge_and_late_joiner_fs() {
    let cfg = NamespaceConfig::new("media-test/v2").unwrap();
    let mut rng = TestRng(99);
    let peer_a = "11111111111111111111111111111111";
    let kem = EphemeralRoomKem::generate(&mut rng);
    let commit = member_media_commitment(peer_a, kem.public_bytes(), None).unwrap();

    // Late joiner with counter > 0 gets media_secret == None.
    let late_in = InboundSenderKey::new_with_gen([9, 9, 9, 9], 1, 1, [0x44; 32], [0x55; 32]);
    assert!(late_in.media_secret().is_none());
    let fresh_in = InboundSenderKey::new_with_gen([9, 9, 9, 9], 1, 0, [0x44; 32], [0x55; 32]);
    assert!(fresh_in.media_secret().is_some());

    let sk1 = OutboundSenderKey::from_parts_with_gen([1, 1, 1, 1], 1, [0x10; 32], [0x20; 32], 0);
    let sk2 = OutboundSenderKey::from_parts_with_gen([2, 2, 2, 2], 2, [0x30; 32], [0x40; 32], 0);
    let sk3 = OutboundSenderKey::from_parts_with_gen([3, 3, 3, 3], 3, [0x50; 32], [0x60; 32], 0);
    let ek1 = derive_media_epoch_key(&cfg, "r", peer_a, sk1.epoch(), 1, sk1.spk(), &commit, sk1.media_secret()).unwrap();
    let ek2 = derive_media_epoch_key(&cfg, "r", peer_a, sk2.epoch(), 2, sk2.spk(), &commit, sk2.media_secret()).unwrap();
    let ek3 = derive_media_epoch_key(&cfg, "r", peer_a, sk3.epoch(), 3, sk3.spk(), &commit, sk3.media_secret()).unwrap();

    let mut tx1 = SFrameSender::new(&ek1, 0).unwrap();
    let p1a = tx1.seal(b"e1-a", b"", 0).unwrap();
    let p1b = tx1.seal(b"e1-b", b"", 0).unwrap();
    let mut tx2 = SFrameSender::new(&ek2, 0).unwrap();
    let p2 = tx2.seal(b"e2", b"", 0).unwrap();

    let mut rx = SFrameReceiver::new(peer_a).unwrap();
    assert!(rx.install_epoch(&ek1, 1000, false).unwrap());
    // Scheduled rotation (purge_prior = false) keeps prior epoch for grace period.
    assert!(rx.install_epoch(&ek2, 2000, false).unwrap());
    assert_eq!(rx.open(2500, &p1a, b"", 0).as_deref(), Some(&b"e1-a"[..]));
    // Expired grace window rejects p1b.
    assert!(rx.open(2000 + MEDIA_PRIOR_EPOCH_GRACE_MS, &p1b, b"", 0).is_none());

    // Eviction/revocation (purge_prior = true) wipes prior immediately.
    assert!(rx.install_epoch(&ek3, 3000, true).unwrap());
    assert!(rx.open(3001, &p2, b"", 0).is_none());
    // Downgrade/re-install of retired epoch rejected.
    assert!(!rx.install_epoch(&ek2, 3002, false).unwrap());
}

#[test]
fn room_engine_media_lifecycle_safety_numbers_and_purge() {
    let cfg = NamespaceConfig::new("media-room/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x33; 32]).unwrap();
    let mut rng = TestRng(123);
    let now_s = 1_750_000_000u64;
    let now_ms = now_s * 1_000;

    let id_a = HybridIdentity::generate(&mut rng, &cfg);
    let root_b = HybridIdentity::generate(&mut rng, &cfg);
    let dev_b = HybridIdentity::generate(&mut rng, &cfg);
    let req_b = dev_b.create_device_link_request(&cfg, "cam", &mut rng).unwrap();
    let cert_b = root_b
        .issue_delegation_cert(&cfg, &req_b, 1, now_s, now_s + 3600, CAP_ALL, &mut rng)
        .unwrap();
    let id_b = dev_b.with_delegation(&cfg, cert_b).unwrap();

    let pa = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let pb = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    let mut ra = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        pa.into(),
        Some(id_a),
        IpPrivacy::TrustedDirect,
        false,
        RoomLimits::default(),
        now_ms,
        &mut rng,
    )
    .unwrap();
    let mut rb = RoomEngine::new(
        cfg.clone(),
        secret.clone(),
        pb.into(),
        Some(id_b),
        IpPrivacy::TrustedDirect,
        false,
        RoomLimits::default(),
        now_ms,
        &mut rng,
    )
    .unwrap();

    // Without TURN in trusted_direct, untrusted peer cannot start media WebRTC.
    let ca = ra.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pb.into()] });
    let cb = rb.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pa.into()] });
    let ca2 = deliver_ws(pa, ca, pb, &mut rb, now_ms, &mut rng);
    let cb2 = deliver_ws(pb, cb, pa, &mut ra, now_ms, &mut rng);
    let _ = deliver_ws(pb, ca2, pa, &mut ra, now_ms, &mut rng);
    let _ = deliver_ws(pa, cb2, pb, &mut rb, now_ms, &mut rng);

    let pol_untrusted = ra.peer_media_rtc_policy(pb, now_ms);
    assert!(!pol_untrusted.allowed);
    assert!(pol_untrusted.relay_only);

    ra.handle_input(
        now_ms,
        &mut rng,
        RoomInput::SetPeerDirectTrust {
            peer_id: pb.into(),
            trusted: true,
        },
    );
    let pol_trusted = ra.peer_media_rtc_policy(pb, now_ms);
    assert!(pol_trusted.allowed);
    assert!(!pol_trusted.relay_only);

    // Enable media and verify mutual 60-digit safety numbers match.
    let em_a = ra.enable_media(now_ms, &mut rng, true);
    let em_b = rb.enable_media(now_ms, &mut rng, true);
    assert!(em_a.iter().any(|c| matches!(c, RoomCommand::EmitMediaEpochChanged { .. })));
    assert!(em_b.iter().any(|c| matches!(c, RoomCommand::EmitMediaEpochChanged { .. })));
    assert_eq!(ra.peer_safety_number(pb, now_ms), rb.peer_safety_number(pa, now_ms));
    assert_eq!(ra.media_safety_number(now_ms), rb.media_safety_number(now_ms));

    // Exported outbound/inbound media keys interop end-to-end.
    let a_out = ra.outbound_media_key(now_ms).unwrap();
    let a_in_b = rb.inbound_media_key(pa, now_ms).unwrap();
    let mut tx = SFrameSender::new(&a_out, 0).unwrap();
    let mut rx = SFrameReceiver::new(pa).unwrap();
    assert!(rx.install_epoch(&a_in_b, now_ms, false).unwrap());
    let wire = tx.seal(b"live-opus", b"hdr", 0).unwrap();
    assert_eq!(rx.open(now_ms, &wire, b"hdr", 0).as_deref(), Some(&b"live-opus"[..]));

    // Revoking B emits EmitMediaEpochChanged with purge_prior = true.
    let tomb = root_b
        .issue_revocation_tombstone(&cfg, 1, now_s + 10, None, Some(1), 2, &mut rng)
        .unwrap();
    let rev_cmds = ra.ingest_revocation((now_s + 10) * 1000, &mut rng, tomb).unwrap();
    assert!(rev_cmds.iter().any(|c| matches!(
        c,
        RoomCommand::EmitMediaEpochChanged { peer_id, purge_prior, .. }
        if peer_id == pa && *purge_prior
    )));

    // Expired local delegation on B fails closed for media keys and RTC policy.
    let expired_ms = (now_s + 3600 + MAX_DELEGATION_CLOCK_SKEW_S + 1) * 1000;
    assert!(rb.outbound_media_key(expired_ms).is_err());
    assert!(!rb.peer_media_rtc_policy(pa, expired_ms).allowed);
}

#[test]
fn sframe_suite_0x0005_aad_boundary_and_max_frame_size() {
    assert_eq!(SFRAME_CIPHER_SUITE_AES_256_GCM_SHA512_128, 0x0005);
    let cfg = NamespaceConfig::new("media-rfc/v1").unwrap();
    let mut rng = TestRng(55);
    let peer_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let kem = EphemeralRoomKem::generate(&mut rng);
    let commit = member_media_commitment(peer_a, kem.public_bytes(), None).unwrap();
    let sk = OutboundSenderKey::from_parts_with_gen([5, 6, 7, 8], 1, [0x51; 32], [0x52; 32], 0);
    let ek = derive_media_epoch_key(&cfg, "r", peer_a, sk.epoch(), 1, sk.spk(), &commit, sk.media_secret()).unwrap();

    // Prefix boundary shift tamper must fail authentication.
    let mut tx = SFrameSender::new(&ek, 0).unwrap();
    let mut rx = SFrameReceiver::new(peer_a).unwrap();
    rx.install_epoch(&ek, 1000, false).unwrap();
    let sealed = tx.seal(b"\xaa\xbb\xcc\xddpayload", b"xy", 4).unwrap();
    assert_eq!(rx.open(1000, &sealed, b"xy", 4).as_deref(), Some(&b"\xaa\xbb\xcc\xddpayload"[..]));
    // Different prefix length split with same concatenated meta||prefix bytes must fail.
    assert!(rx.open(1000, &sealed, b"xy\xaa", 3).is_none());

    // Exact MAX_MEDIA_FRAME_BYTES plaintext seals and opens symmetrically.
    let big = vec![0x7au8; MAX_MEDIA_FRAME_BYTES];
    let big_sealed = tx.seal(&big, b"m", 0).unwrap();
    assert!(big_sealed.len() > MAX_MEDIA_FRAME_BYTES);
    let big_opened = rx.open(1001, &big_sealed, b"m", 0).expect("max frame must open");
    assert_eq!(big_opened.len(), MAX_MEDIA_FRAME_BYTES);

    // MediaEpochKey cursor allows stepping past 4096 incrementally.
    let mut prev_ok = false;
    let d4000 = ek.derive_step_key(4000, 0).unwrap();
    let d5000 = ek.derive_step_key(5000, 0).unwrap();
    if d4000.kid() != d5000.kid() {
        prev_ok = true;
    }
    assert!(prev_ok);
    assert!(ek.derive_step_key(10_000, 0).is_err());
}

#[test]
fn room_engine_prevents_nonce_reuse_late_join_and_broadcast_media_signal() {
    let cfg = NamespaceConfig::new("media-iso/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0x77; 32]).unwrap();
    let mut rng = TestRng(777);
    let now_ms = 1_750_000_000_000u64;
    let pa = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let pb = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let pc = "cccccccccccccccccccccccccccccccc";

    let mut ra = RoomEngine::new(cfg.clone(), secret.clone(), pa.into(), None, IpPrivacy::TrustedDirect, false, RoomLimits::default(), now_ms, &mut rng).unwrap();
    let mut rb = RoomEngine::new(cfg.clone(), secret.clone(), pb.into(), None, IpPrivacy::TrustedDirect, false, RoomLimits::default(), now_ms, &mut rng).unwrap();
    let mut rc = RoomEngine::new(cfg.clone(), secret.clone(), pc.into(), None, IpPrivacy::TrustedDirect, false, RoomLimits::default(), now_ms, &mut rng).unwrap();

    // Pair A and B (no chat messages sent).
    let ca = ra.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pb.into()] });
    let cb = rb.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pa.into()] });
    let ca2 = deliver_ws(pa, ca, pb, &mut rb, now_ms, &mut rng);
    let cb2 = deliver_ws(pb, cb, pa, &mut ra, now_ms, &mut rng);
    let _ = deliver_ws(pb, ca2, pa, &mut ra, now_ms, &mut rng);
    let _ = deliver_ws(pa, cb2, pb, &mut rb, now_ms, &mut rng);

    ra.handle_input(now_ms, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: pb.into(), trusted: true });
    rb.handle_input(now_ms, &mut rng, RoomInput::SetPeerDirectTrust { peer_id: pa.into(), trusted: true });

    // Enabling media twice with zero chat messages rotates the epoch so nonces are never reused.
    let _ = ra.enable_media(now_ms, &mut rng, true);
    let k1 = ra.outbound_media_key(now_ms).unwrap();
    let em2 = ra.enable_media(now_ms, &mut rng, true);
    let k2 = ra.outbound_media_key(now_ms).unwrap();
    assert!(k2.gen() > k1.gen());
    assert_ne!(k2.epoch(), k1.epoch());
    let _ = deliver_ws(pa, em2, pb, &mut rb, now_ms, &mut rng);

    // Late joiner C joining a media-only room (counter == 0, media_key_exported == true) rotates A's key.
    let _ = rb.enable_media(now_ms, &mut rng, true);
    let gen_before_c = ra.outbound_media_key(now_ms).unwrap().gen();
    let ca_c = ra.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pb.into(), pc.into()] });
    let cc_a = rc.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pa.into(), pb.into()] });
    let cb_c = rb.handle_input(now_ms, &mut rng, RoomInput::RosterUpdate { peers: vec![pa.into(), pc.into()] });
    let c_to_a = deliver_ws(pc, cc_a, pa, &mut ra, now_ms, &mut rng);
    let a_gen_after_c = ra.outbound_media_key(now_ms).unwrap().gen();
    assert!(a_gen_after_c > gen_before_c);
    let _ = deliver_ws(pa, ca_c, pc, &mut rc, now_ms, &mut rng);
    let _ = deliver_ws(pa, c_to_a, pb, &mut rb, now_ms, &mut rng);
    let _ = deliver_ws(pb, cb_c, pc, &mut rc, now_ms, &mut rng);

    // A trusts B but not C; send_media_signal to B delivers only to B (never C, never EmitBinary).
    let sig_cmds = ra.send_media_signal(
        now_ms,
        pb,
        &json!({
            "kind": "ice",
            "candidate": "candidate:1 1 UDP 2122260223 192.0.2.10 50000 typ host",
            "sdpMid": "0",
            "sdpMLineIndex": 0,
        }),
    );
    assert_eq!(sig_cmds.len(), 1);
    assert!(matches!(&sig_cmds[0], RoomCommand::SendWsSignal { to, .. } if to == pb));
    let b_rx = deliver_ws(pa, sig_cmds, pb, &mut rb, now_ms, &mut rng);
    assert!(b_rx.iter().any(|c| matches!(c, RoomCommand::EmitMediaSignal { from, .. } if from == pa)));
    assert!(!b_rx.iter().any(|c| matches!(c, RoomCommand::EmitBinary { .. })));

    // Untrusted C without TURN is refused for media signaling.
    let refused_c = ra.send_media_signal(
        now_ms,
        pc,
        &json!({
            "kind": "ice",
            "candidate": "candidate:1 1 UDP 2122260223 192.0.2.10 50000 typ host",
        }),
    );
    assert!(refused_c.is_empty());

    // C leaves -> A rotates with purge_prior=true and B receives EmitMediaEpochChanged { peer_id: A, purge_prior: true }.
    let leave_a = ra.handle_input(now_ms + 1000, &mut rng, RoomInput::RosterUpdate { peers: vec![pb.into()] });
    let b_after_leave = deliver_ws(pa, leave_a, pb, &mut rb, now_ms + 1000, &mut rng);
    assert!(b_after_leave.iter().any(|c| matches!(
        c,
        RoomCommand::EmitMediaEpochChanged { peer_id, purge_prior, .. }
        if peer_id == pa && *purge_prior
    )));

    // Disabling media after exporting a key rotates the epoch so a subsequent joiner cannot receive it.
    let gen_before_disable = ra.outbound_media_key(now_ms + 2000).unwrap().gen();
    let _ = ra.enable_media(now_ms + 2000, &mut rng, false);
    assert!(ra.outbound_media_key(now_ms + 2000).unwrap().gen() > gen_before_disable);
}
