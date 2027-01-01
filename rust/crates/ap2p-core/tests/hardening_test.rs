use ap2p_core::config::{IpPrivacy, NamespaceConfig, RoomLimits};
use ap2p_core::derivations::RoomSecret;
use ap2p_core::identity::{scrubbed_url_without_fragment, HybridIdentity};
use ap2p_core::json_guard::check_json_depth;
use ap2p_core::padding::unpad;
use ap2p_core::pq::{Secret32, Secret64};
use ap2p_core::room::RoomEngine;
use ap2p_core::sealed_state::{export_sealed, import_sealed, SealedStateGuard};
use ap2p_core::sender_key::{EphemeralRoomKem, OutboundSenderKey};
use ap2p_core::session::{OpenOutcome, PrivateBundle, Session};
use ap2p_core::EntropySource;

struct FixedRng(u64);
impl EntropySource for FixedRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 32) as u8;
        }
    }
}

#[test]
fn namespace_validation_rejects_invalid_and_has_no_vendor_default() {
    for bad in ["", "has space", "bad|pipe", "emoji😀", &"a".repeat(129)] {
        assert!(
            NamespaceConfig::new(bad).is_err(),
            "expected err for {bad:?}"
        );
    }
    let ok = NamespaceConfig::new("my-app/v1.0_beta").unwrap();
    assert_eq!(ok.channel_label(), "my-app/v1.0_beta");
    assert_eq!(ok.storage_prefix(), "my-app/v1.0_beta");
}

#[test]
fn debug_formatting_redacts_all_secrets() {
    let mut rng = FixedRng(7);
    let cfg = NamespaceConfig::new("redact-test/v1").unwrap();
    let secret = RoomSecret::from_bytes(vec![0xab; 32]).unwrap();
    let s32 = Secret32([0xcd; 32]);
    let s64 = Secret64([0xef; 64]);
    let kem = EphemeralRoomKem::generate(&mut rng);
    let skey = OutboundSenderKey::generate(0, &mut rng);
    let hid = HybridIdentity::generate(&mut rng, &cfg);
    let priv_b = PrivateBundle::generate(&mut rng);
    let bob_pub = PrivateBundle::generate(&mut rng).public_bundle(None);
    let session = Session::begin(&cfg, &priv_b, None, &bob_pub, "ctx", &mut rng).unwrap();
    let engine = RoomEngine::new(
        cfg,
        secret.clone(),
        "00000000000000000000000000000001".into(),
        Some(hid.clone()),
        IpPrivacy::TrustedDirect,
        false,
        RoomLimits::default(),
        0,
        &mut rng,
    )
    .unwrap();

    for dbg in [
        format!("{secret:?}"),
        format!("{s32:?}"),
        format!("{s64:?}"),
        format!("{kem:?}"),
        format!("{skey:?}"),
        format!("{hid:?}"),
        format!("{priv_b:?}"),
        format!("{session:?}"),
        format!("{engine:?}"),
    ] {
        assert!(dbg.contains("<redacted>"), "missing <redacted> in {dbg}");
        assert!(!dbg.contains("abababab"), "secret leaked in {dbg}");
        assert!(!dbg.contains("cdcdcdcd"), "secret leaked in {dbg}");
        assert!(!dbg.contains("efefefef"), "secret leaked in {dbg}");
    }
}

#[test]
fn json_depth_guard_enforces_limit_32() {
    let ok = format!("{}{}", "{".repeat(32), "}".repeat(32));
    let deep = format!("{}{}", "{".repeat(33), "}".repeat(33));
    assert!(check_json_depth(ok.as_bytes(), 32));
    assert!(!check_json_depth(deep.as_bytes(), 32));
    assert!(check_json_depth(
        br#"{"s":"{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{"}"#,
        32
    ));
}

#[test]
fn sealed_state_anti_rollback_and_namespace_isolation() {
    let mut rng = FixedRng(123);
    let cfg_a = NamespaceConfig::new("app-a/v1").unwrap();
    let cfg_b = NamespaceConfig::new("app-b/v1").unwrap();
    let key = [0x99u8; 32];
    let mut guard = SealedStateGuard::new();

    let (blob1, g1, _) = export_sealed(&cfg_a, &key, &mut guard, b"state-1", &mut rng).unwrap();
    let (blob2, g2, _) = export_sealed(&cfg_a, &key, &mut guard, b"state-2", &mut rng).unwrap();
    assert_eq!((g1, g2), (1, 2));

    // Wrong namespace rejected.
    assert!(import_sealed(&cfg_b, &key, &blob1, &SealedStateGuard::new()).is_err());

    // Valid import advances guard to generation 2.
    let (pt2, next_guard) = import_sealed(&cfg_a, &key, &blob2, &SealedStateGuard::new()).unwrap();
    assert_eq!(pt2.as_slice(), b"state-2");

    // Replaying older generation 1 MUST fail (anti-rollback).
    assert!(import_sealed(&cfg_a, &key, &blob1, &next_guard).is_err());
    // Re-importing same generation with different save_token MUST fail (concurrent fork).
    let mut fork_guard = SealedStateGuard::with_expected(1, [0x01; 16]);
    let (blob2_fork, _, _) =
        export_sealed(&cfg_a, &key, &mut fork_guard, b"forked", &mut rng).unwrap();
    assert!(import_sealed(&cfg_a, &key, &blob2_fork, &next_guard).is_err());
}

#[test]
fn session_full_turn_and_again_dedup() {
    let mut rng = FixedRng(999);
    let cfg = NamespaceConfig::new("dm-app/v1").unwrap();
    let ana_priv = PrivateBundle::generate(&mut rng);
    let bob_priv = PrivateBundle::generate(&mut rng);
    let bob_pub = bob_priv.public_bundle(None);

    let mut ana = Session::begin(&cfg, &ana_priv, None, &bob_pub, "topic", &mut rng).unwrap();
    let e0 = ana
        .seal(Some((&bob_pub, "topic")), b"first", &mut rng)
        .unwrap();
    let e1 = ana
        .seal(Some((&bob_pub, "topic")), b"second", &mut rng)
        .unwrap();

    // Accept e1 first, open e0 late via skipped key, then confirm Again dedup!
    let (mut bob, p1) = Session::accept(&cfg, &bob_priv, None, &e1, "topic").unwrap();
    assert_eq!(p1, b"second");
    assert_eq!(
        bob.open(&e0, &mut rng),
        OpenOutcome::Opened(b"first".to_vec())
    );
    assert_eq!(bob.open(&e0, &mut rng), OpenOutcome::Again);

    bob.prepare_responder_turn(&mut rng).unwrap();
    let reply = bob.seal(None, b"reply from bob", &mut rng).unwrap();

    assert_eq!(
        ana.open(&reply, &mut rng),
        OpenOutcome::Opened(b"reply from bob".to_vec())
    );
    assert_eq!(ana.open(&reply, &mut rng), OpenOutcome::Again);
    let back = ana.seal(None, b"reply from ana", &mut rng).unwrap();
    assert_eq!(
        bob.open(&back, &mut rng),
        OpenOutcome::Opened(b"reply from ana".to_vec())
    );
}

#[test]
fn forged_initiator_identity_in_start_header_is_rejected() {
    use ap2p_core::pq::{mlkem1024_public, x25519_public, xwing_public};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    let mut rng = FixedRng(2026);
    let cfg = NamespaceConfig::new("dm-app/v1").unwrap();
    let ana_id = HybridIdentity::generate(&mut rng, &cfg);
    let ana_priv = PrivateBundle::generate(&mut rng);
    let bob_priv = PrivateBundle::generate(&mut rng);
    let bob_pub = bob_priv.public_bundle(None);

    let mut bad_bid = ana_id
        .sign_bundle(
            &cfg,
            &x25519_public(&ana_priv.kx),
            &xwing_public(&ana_priv.xw),
            &mlkem1024_public(&ana_priv.mk),
            &mut rng,
        )
        .unwrap();
    let mut ed_sig = STANDARD.decode(&bad_bid.ed_sig).unwrap();
    ed_sig[0] ^= 1;
    bad_bid.ed_sig = STANDARD.encode(ed_sig);

    // begin_with_seeds / begin validates my_pub too, so forged id_a is rejected before sealing!
    assert!(Session::begin(&cfg, &ana_priv, Some(bad_bid), &bob_pub, "topic", &mut rng).is_none());
}

#[test]
fn invite_url_fragment_scrubbing_and_unpad_rejections() {
    assert_eq!(
        scrubbed_url_without_fragment("https://example.invalid/chat#secret123"),
        "https://example.invalid/chat"
    );
    assert_eq!(
        scrubbed_url_without_fragment("https://example.invalid/chat"),
        "https://example.invalid/chat"
    );
    assert_eq!(unpad(&vec![0u8; 256]), None);
    let mut bad_marker = vec![0u8; 256];
    bad_marker[10] = 0x7f;
    assert_eq!(unpad(&bad_marker), None);
}

#[test]
fn protocol_hardening_regressions_session_sealed_state_sdp_and_chunks() {
    use ap2p_core::chunking::{
        split_into_chunks, ChunkEncoding, ChunkReassembler, ChunkResult, DropReason,
    };
    use ap2p_core::ip_privacy::{sanitize_and_validate_sdp, scrub_ice_candidate};

    // Initiator must decrypt multiple responder first-turn messages (incl. out-of-order).
    let mut rng = FixedRng(3030);
    let cfg = NamespaceConfig::new("t103/v1").unwrap();
    let ana_priv = PrivateBundle::generate(&mut rng);
    let bob_priv = PrivateBundle::generate(&mut rng);
    let bob_pub = bob_priv.public_bundle(None);
    let mut ana = Session::begin(&cfg, &ana_priv, None, &bob_pub, "ctx", &mut rng).unwrap();
    let e0 = ana
        .seal(Some((&bob_pub, "ctx")), b"start", &mut rng)
        .unwrap();
    let (mut bob, _) = Session::accept(&cfg, &bob_priv, None, &e0, "ctx").unwrap();
    bob.prepare_responder_turn(&mut rng).unwrap();
    let r0 = bob.seal(None, b"reply-0", &mut rng).unwrap();
    let r1 = bob.seal(None, b"reply-1", &mut rng).unwrap();
    let r2 = bob.seal(None, b"reply-2", &mut rng).unwrap();
    assert_eq!(
        ana.open(&r0, &mut rng),
        OpenOutcome::Opened(b"reply-0".to_vec())
    );
    assert_eq!(
        ana.open(&r2, &mut rng),
        OpenOutcome::Opened(b"reply-2".to_vec())
    );
    assert_eq!(
        ana.open(&r1, &mut rng),
        OpenOutcome::Opened(b"reply-1".to_vec())
    );

    // Cross-slot sealed-state swap must fail authentication.
    let key = [0x55u8; 32];
    let mut g_bob = SealedStateGuard::for_slot("session:bob");
    let (blob_bob, _, _) = export_sealed(&cfg, &key, &mut g_bob, b"bob-state", &mut rng).unwrap();
    assert!(import_sealed(
        &cfg,
        &key,
        &blob_bob,
        &SealedStateGuard::for_slot("session:mallory")
    )
    .is_err());
    let (pt, next_bob) = import_sealed(
        &cfg,
        &key,
        &blob_bob,
        &SealedStateGuard::for_slot("session:bob"),
    )
    .unwrap();
    assert_eq!(pt.as_slice(), b"bob-state");
    assert_eq!(next_bob.slot(), Some("session:bob"));

    // Case-insensitive RFC 8445 allowlist & a=rtcp/a=remote-candidates drop.
    let scrubbed = scrub_ice_candidate(
        "candidate:1 1 UDP 41885439 198.51.100.1 3478 TYP RELAY RADDR 203.0.113.9 RPORT 54321 secret-ext 999",
        false,
    )
    .expect("relay passes");
    assert!(!scrubbed.contains("203.0.113.9"));
    assert!(!scrubbed.contains("54321"));
    assert!(!scrubbed.contains("secret-ext"));
    assert!(scrubbed.contains("raddr 0.0.0.0 rport 0"));
    let sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\nc=IN IP4 192.0.2.1\r\na=rtcp:9 IN IP4 192.0.2.1\r\na=remote-candidates:1 192.0.2.1 5000\r\na=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF\r\na=setup:actpass\r\n";
    let clean = sanitize_and_validate_sdp(sdp, false).unwrap();
    assert!(!clean.contains("192.0.2.1"));
    assert!(!clean.contains("a=remote-candidates"));

    // NamespaceConfig Deserialize validates constraints.
    assert!(serde_json::from_str::<NamespaceConfig>(r#"{"namespace":"bad|pipe"}"#).is_err());
    assert!(
        serde_json::from_str::<NamespaceConfig>(r#"{"namespace":"ok/v1","channel_label":""}"#)
            .is_err()
    );
    let parsed_cfg: NamespaceConfig = serde_json::from_str(r#"{"namespace":"ok/v1"}"#).unwrap();
    assert_eq!(parsed_cfg.channel_label(), "ok/v1");

    // ChunkReassembler verifies chunk_id on completion.
    let mut chunks = split_into_chunks(ChunkEncoding::Bin, &vec![7u8; 5000], 3000);
    // Flip a byte inside chunk 0 (same length, valid base64) -> chunk_id mismatch on completion!
    chunks[0].d = "AAAA".to_string() + &chunks[0].d[4..];
    let mut re = ChunkReassembler::new(8, 8 * 1024 * 1024, 60_000);
    assert_eq!(re.push(0, &chunks[0]), ChunkResult::Pending);
    assert_eq!(
        re.push(1, &chunks[1]),
        ChunkResult::Dropped {
            id: chunks[0].id.clone(),
            reason: DropReason::InvalidChunk
        }
    );
}
