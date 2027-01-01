use std::env;
use std::fs;
use std::path::Path;

use ap2p_core::blob::{
    cidv1_raw_from_bytes, cidv1_to_base32, encode_ap2f_frame, encode_merkle_proof, merkle_proof,
    merkle_root, pack_encrypted_blob_to_car, Ap2fFrame, Ap2fKind, BlobKey,
};
use ap2p_core::chunking::{chunk_id, split_into_chunks, ChunkEncoding};
use ap2p_core::config::{MailboxRotation, NamespaceConfig};
use ap2p_core::delegation::{
    delegation_cert_hash, pairing_safety_number, CAP_ALL, CAP_ROOM,
};
use ap2p_core::derivations::{
    derive_mailbox_key, derive_mailbox_room_id, derive_pubsub_topic, derive_room_id,
    derive_sig_key, mailbox_bucket_for_write, mailbox_buckets_for_read, to_hex, RoomSecret,
};
use ap2p_core::envelope::{seal_control, seal_mailbox_blob};
use ap2p_core::identity::{encode_invite_fragment, parse_invite_fragment, HybridIdentity, EMOJI64};
use ap2p_core::media::{
    compute_group_safety_number, compute_peer_safety_number, derive_media_epoch_key,
    encode_sframe_header, format_u64_hex, make_sframe_kid, member_media_commitment, sframe_nonce,
    MemberIdentityBind, SFrameSender,
};
use ap2p_core::ip_privacy::{
    allows_direct_in_mesh, sanitize_and_validate_sdp, scrub_ice_candidate,
};
use ap2p_core::padding::{pad, padded_length};
use ap2p_core::pq::{
    mlkem1024_public, x25519_public, xwing_public, MLKEM1024_SEED_LEN, XWING_SEED_LEN,
};
use ap2p_core::replay::{join_iv, Sealer};
use ap2p_core::sealed_state::SealedStateGuard;
use ap2p_core::sender_key::{EphemeralRoomKem, OutboundSenderKey};
use ap2p_core::session::{BeginSeeds, PrivateBundle, Session, TurnSeeds};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};

fn b64(b: &[u8]) -> String {
    STANDARD.encode(b)
}
fn b64u(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn fill_seq(len: usize, start: u8) -> Vec<u8> {
    (0..len).map(|i| start.wrapping_add(i as u8)).collect()
}

fn arr32(start: u8) -> [u8; 32] {
    fill_seq(32, start).try_into().expect("32")
}
fn arr64(start: u8) -> [u8; 64] {
    fill_seq(64, start).try_into().expect("64")
}
fn arr16(start: u8) -> [u8; 16] {
    fill_seq(16, start).try_into().expect("16")
}
fn arr12(start: u8) -> [u8; 12] {
    fill_seq(12, start).try_into().expect("12")
}

fn build_padding() -> Value {
    let cases: Vec<Value> = [0usize, 1, 255, 256, 511, 512, 4095, 4096, 65_535, 65_536]
        .into_iter()
        .map(|n| {
            let data = fill_seq(n, 0x31);
            let target = padded_length(n).expect("len");
            let sample = if n <= 256 {
                Some(to_hex(&pad(&data)))
            } else {
                None
            };
            json!({
                "input_len": n,
                "padded_len": target,
                "sample_hex": sample,
            })
        })
        .collect();
    json!({
        "version": 1,
        "cases": cases,
        "invalid_lengths": [0, 1, 128, 255, 257, 300, 4097, 65_537]
    })
}

fn build_room() -> Value {
    let ns_a = NamespaceConfig::new("acme-chat/v1").expect("ns");
    let ns_b = NamespaceConfig::new("other.app/v2").expect("ns");
    let secret_bytes = arr32(0x10);
    let secret = RoomSecret::from_bytes(secret_bytes.to_vec()).expect("secret");
    let peer_a = "00000000000000000000000000000001";
    let peer_b = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

    let mut derivations = Vec::new();
    for cfg in [&ns_a, &ns_b] {
        let room_id = derive_room_id(&secret, cfg);
        let k_sig_a = derive_sig_key(&secret, cfg, peer_a).expect("k_sig");
        let pubsub = derive_pubsub_topic(&secret, cfg);
        let mbx_id_static = derive_mailbox_room_id(&secret, cfg, "static");
        derivations.push(json!({
            "namespace": cfg.namespace(),
            "room_id": room_id,
            "k_sig_a_hex": to_hex(&*k_sig_a),
            "pubsub_topic": pubsub,
            "mailbox_room_id_static": mbx_id_static,
        }));
    }

    let room_id_a = derive_room_id(&secret, &ns_a);
    let k_sig_a = derive_sig_key(&secret, &ns_a, peer_a).expect("k_sig");
    let epoch = [0x6b, 0x5c, 0x81, 0x22];
    let conn_nonce = arr16(0x44);
    let mut sealer = Sealer::with_conn_nonce(conn_nonce, epoch);
    let hello_json = r#"{"kind":"hello","rk":"test"}"#;
    let env0 = seal_control(
        &ns_a,
        &room_id_a,
        peer_a,
        peer_b,
        &k_sig_a,
        &mut sealer,
        hello_json,
    )
    .expect("seal");
    let restart_json = r#"{"kind":"restart","ask":true}"#;
    let env1 = seal_control(
        &ns_a,
        &room_id_a,
        peer_a,
        peer_b,
        &k_sig_a,
        &mut sealer,
        restart_json,
    )
    .expect("seal");

    json!({
        "version": 1,
        "secret_b64url": b64u(&secret_bytes),
        "peer_a": peer_a,
        "peer_b": peer_b,
        "derivations": derivations,
        "sealer_epoch_hex": to_hex(&epoch),
        "sealer_ivs": [
            to_hex(&join_iv(epoch, 0)),
            to_hex(&join_iv(epoch, 1)),
            to_hex(&join_iv(epoch, 2))
        ],
        "control": {
            "namespace": ns_a.namespace(),
            "room_id": room_id_a,
            "from": peer_a,
            "to": peer_b,
            "hello_plaintext": hello_json,
            "hello_envelope": env0.to_json_string(),
            "restart_plaintext": restart_json,
            "restart_envelope": env1.to_json_string(),
        }
    })
}

fn build_sender_keys() -> Value {
    let cfg = NamespaceConfig::new("acme-chat/v1").expect("ns");
    let secret = RoomSecret::from_bytes(arr32(0x20).to_vec()).expect("secret");
    let room_id = derive_room_id(&secret, &cfg);
    let from = "11111111111111111111111111111111";
    let to = "22222222222222222222222222222222";

    let receiver_kem = EphemeralRoomKem::from_seed(arr32(0x41));
    let mut sender =
        OutboundSenderKey::from_parts([0xde, 0xad, 0xbe, 0xef], arr32(0x51), arr32(0x61), 0);
    let skey_msg = sender
        .wrap_for_peer_with_seed(
            &cfg,
            &room_id,
            from,
            to,
            receiver_kem.public_bytes(),
            &arr64(0x71),
            &arr12(0x81),
        )
        .expect("wrap");

    let p0 = r#"{"kind":"msg","payload":{"text":"first"}}"#;
    let p1 = r#"{"kind":"msg","payload":{"text":"second"}}"#;
    let e0 = sender
        .seal_data_json(&cfg, &room_id, from, p0)
        .expect("seal 0");
    let e1 = sender
        .seal_data_json(&cfg, &room_id, from, p1)
        .expect("seal 1");
    let bin_plain = vec![0x00, 0x01, 0x02, 0xfe, 0xff];
    let bin_env = sender
        .seal_data_binary(&cfg, &room_id, from, &bin_plain)
        .expect("seal bin");

    // Late-joiner skey at counter=3 cannot decrypt e0/e1/bin_env
    let late_skey = sender
        .wrap_for_peer_with_seed(
            &cfg,
            &room_id,
            from,
            to,
            receiver_kem.public_bytes(),
            &arr64(0x91),
            &arr12(0xa1),
        )
        .expect("late wrap");
    let p3 = r#"{"kind":"msg","payload":{"text":"after-join"}}"#;
    let e3 = sender
        .seal_data_json(&cfg, &room_id, from, p3)
        .expect("seal 3");

    json!({
        "version": 1,
        "namespace": cfg.namespace(),
        "room_id": room_id,
        "from": from,
        "to": to,
        "receiver_rk_seed_b64url": b64u(&arr32(0x41)),
        "skey": skey_msg,
        "msg0_plaintext": p0,
        "msg0_envelope": e0.to_json_string(),
        "msg1_plaintext": p1,
        "msg1_envelope": e1.to_json_string(),
        "bin_plaintext_hex": to_hex(&bin_plain),
        "bin_envelope_hex": to_hex(&bin_env),
        "late_skey": late_skey,
        "msg3_plaintext": p3,
        "msg3_envelope": e3.to_json_string(),
    })
}

fn build_mailbox_rotation() -> Value {
    let cfg = NamespaceConfig::new("acme-chat/v1").expect("ns");
    let secret = RoomSecret::from_bytes(arr32(0x30).to_vec()).expect("secret");
    let midday = 20_452u64 * 86_400 + 43_200;
    let near_midnight = 20_452u64 * 86_400 + (86_400 - 300);

    let daily_bucket = mailbox_bucket_for_write(midday, MailboxRotation::default());
    let daily_id = derive_mailbox_room_id(&secret, &cfg, &daily_bucket);
    let daily_key = derive_mailbox_key(&secret, &cfg, &daily_bucket);
    let inner_json = r#"{"kind":"msg","payload":{"note":"offline hello"}}"#;
    let iv = arr12(0x55);
    let blob = seal_mailbox_blob(&cfg, &daily_id, &daily_key, &iv, inner_json).expect("seal mbx");

    let static_id = derive_mailbox_room_id(&secret, &cfg, "static");
    json!({
        "version": 1,
        "namespace": cfg.namespace(),
        "secret_b64url": b64u(&arr32(0x30)),
        "midday_unix_s": midday,
        "near_midnight_unix_s": near_midnight,
        "daily_bucket": daily_bucket,
        "midday_read_buckets": mailbox_buckets_for_read(midday, MailboxRotation::DailyUtc { lookback_days: 3 }),
        "midnight_read_buckets": mailbox_buckets_for_read(near_midnight, MailboxRotation::DailyUtc { lookback_days: 2 }),
        "static_mailbox_room_id": static_id,
        "daily_mailbox_room_id": daily_id,
        "iv_hex": to_hex(&iv),
        "inner_json": inner_json,
        "blob_hex": to_hex(&blob),
    })
}

fn build_identity() -> Value {
    let cfg = NamespaceConfig::new("acme-chat/v1").expect("ns");
    let seed = arr32(0x77);
    let id = HybridIdentity::from_seed(&seed, &cfg);
    let room_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let peer_id = "0123456789abcdef0123456789abcdef";
    let rk_kem = EphemeralRoomKem::from_seed(arr32(0x79));
    let assertion = id
        .assert_for_room_deterministic(&cfg, room_id, peer_id, rk_kem.public_bytes(), &arr32(0x88))
        .expect("assert");
    let fp = id.fingerprint();

    // Ensure all 6 U+FE0F entries are explicitly represented in the vector file.
    let fe0f_entries: Vec<&str> = EMOJI64
        .iter()
        .copied()
        .filter(|e| e.contains('\u{fe0f}'))
        .collect();

    let invite_secret = RoomSecret::from_bytes(arr32(0x99).to_vec()).expect("secret");
    let bare = encode_invite_fragment(&invite_secret, None);
    let named = encode_invite_fragment(&invite_secret, Some("k"));
    assert_eq!(
        parse_invite_fragment(&bare, None)
            .expect("parse bare")
            .as_bytes(),
        invite_secret.as_bytes()
    );
    assert_eq!(
        parse_invite_fragment(&named, Some("k"))
            .expect("parse named")
            .as_bytes(),
        invite_secret.as_bytes()
    );

    json!({
        "version": 1,
        "namespace": cfg.namespace(),
        "identity_seed_b64url": b64u(&seed),
        "room_id": room_id,
        "peer_id": peer_id,
        "rk_b64url": rk_kem.public_b64url(),
        "assertion": assertion,
        "fingerprint_hex": fp.hex,
        "fingerprint_emoji": fp.emoji,
        "emoji64": EMOJI64.as_slice(),
        "fe0f_entries": fe0f_entries,
        "invite_secret_b64url": b64u(&arr32(0x99)),
        "invite_bare": &*bare,
        "invite_named_k": &*named,
    })
}

fn build_chunking() -> Value {
    let payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
    let chunks = split_into_chunks(ChunkEncoding::Bin, &payload, 4096);
    json!({
        "version": 1,
        "enc": "bin",
        "slice_size": 4096,
        "payload_len": payload.len(),
        "chunk_id": chunk_id(ChunkEncoding::Bin, chunks.len() as u32, &payload),
        "chunk_count": chunks.len(),
        "chunk0_id": chunks[0].id,
        "chunk0_d_len": chunks[0].d.len(),
        "last_chunk_i": chunks.last().expect("last").i,
    })
}

fn build_ip_privacy() -> Value {
    let host_v4 =
        "candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host generation 0 network-id 1";
    let srflx_v4 =
        "candidate:2 1 udp 1686052607 203.0.113.9 54321 typ srflx raddr 192.168.1.42 rport 54321";
    let relay_v4 = "candidate:3 1 udp 41885439 198.51.100.10 49152 typ relay raddr 203.0.113.9 rport 54321 generation 0 network-id 2 network-cost 10";
    let relay_v6 =
        "candidate:4 1 udp 41885439 2001:db8::10 49152 typ relay raddr 2001:db8::99 rport 54321";
    let fp = "a=fingerprint:sha-256 00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";
    let sdp = format!(
        "v=0\r\no=- 123 2 IN IP4 192.168.1.42\r\ns=-\r\nt=0 0\r\nc=IN IP4 203.0.113.9\r\n{fp}\r\na=setup:actpass\r\na={host_v4}\r\na={relay_v4}\r\n"
    );
    let sanitized = sanitize_and_validate_sdp(&sdp, false).expect("valid sdp");
    let weak_sdp = sdp.replace("sha-256", "sha-1");
    let members = vec![
        "00000000000000000000000000000001".to_string(),
        "00000000000000000000000000000002".to_string(),
        "ffffffffffffffffffffffffffffffff".to_string(),
    ];

    json!({
        "version": 1,
        "candidates": {
            "host_v4_dropped": scrub_ice_candidate(host_v4, false).is_none(),
            "srflx_v4_dropped": scrub_ice_candidate(srflx_v4, false).is_none(),
            "relay_v4_in": relay_v4,
            "relay_v4_out": scrub_ice_candidate(relay_v4, false).expect("relay v4"),
            "relay_v6_in": relay_v6,
            "relay_v6_out": scrub_ice_candidate(relay_v6, false).expect("relay v6"),
        },
        "sdp": {
            "raw": sdp,
            "sanitized_relay_only": sanitized,
            "weak_hash_rejected": sanitize_and_validate_sdp(&weak_sdp, true).is_none(),
        },
        "mesh": {
            "members": members,
            "max_direct_peers": 1,
            "pair_0_1_allowed": allows_direct_in_mesh(&members[0], &members[1], &members, Some(1)),
            "pair_0_2_allowed": allows_direct_in_mesh(&members[0], &members[2], &members, Some(1)),
        }
    })
}

fn build_session() -> Value {
    let cfg = NamespaceConfig::new("acme-chat/v1").expect("ns");
    let context = "dm/42";
    let ana_id = HybridIdentity::from_seed(&arr32(0x11), &cfg);
    let bob_id = HybridIdentity::from_seed(&arr32(0x22), &cfg);
    let ana_priv = PrivateBundle::from_seeds(arr32(0x12), arr32(0x13), arr64(0x14));
    let bob_priv = PrivateBundle::from_seeds(arr32(0x22), arr32(0x23), arr64(0x24));

    let ana_bid = ana_id
        .sign_bundle_deterministic(
            &cfg,
            &x25519_public(&ana_priv.kx),
            &xwing_public(&ana_priv.xw),
            &mlkem1024_public(&ana_priv.mk),
            &arr32(0x15),
        )
        .expect("ana bid");
    let bob_bid = bob_id
        .sign_bundle_deterministic(
            &cfg,
            &x25519_public(&bob_priv.kx),
            &xwing_public(&bob_priv.xw),
            &mlkem1024_public(&bob_priv.mk),
            &arr32(0x25),
        )
        .expect("bob bid");
    let bob_pub = bob_priv.public_bundle(Some(bob_bid.clone()));

    let mut ana = Session::begin_with_seeds(
        &cfg,
        &ana_priv,
        Some(ana_bid),
        &bob_pub,
        context,
        &BeginSeeds {
            ek: arr32(0x31),
            xw_encap: arr64(0x32),
            mk_encap: arr32(0x33),
            dh_ratchet: arr32(0x34),
            kem_ratchet: arr32(0x35),
        },
    )
    .expect("begin");
    let e0 = ana
        .seal_with_nonce(
            Some((&bob_pub, context)),
            b"hello bob (pq sealed)",
            &arr16(0x41),
        )
        .expect("seal e0");

    let (mut bob, got0) =
        Session::accept(&cfg, &bob_priv, Some(bob_bid), &e0, context).expect("accept e0");
    assert_eq!(got0, b"hello bob (pq sealed)");

    bob.prepare_responder_turn_with_seeds(&TurnSeeds {
        dh_ratchet: arr32(0x51),
        kem_ratchet: arr32(0x52),
        xw_encap: arr64(0x53),
        auth_encap: arr64(0x54),
    })
    .expect("prep bob");
    let e1 = bob
        .seal_with_nonce(None, b"hello ana (sealed ongoing)", &arr16(0x61))
        .expect("seal e1");

    let mut guard = SealedStateGuard::new();
    let storage_key = arr32(0xaa);
    let (sealed_state, gen, tok) = ana
        .export_sealed_deterministic(&storage_key, &mut guard, &arr12(0xbb), &arr16(0xcc))
        .expect("export sealed");

    let _ = (XWING_SEED_LEN, MLKEM1024_SEED_LEN);
    json!({
        "version": 1,
        "namespace": cfg.namespace(),
        "context": context,
        "ana_kx_seed_b64url": b64u(&ana_priv.kx),
        "ana_xw_seed_b64url": b64u(&ana_priv.xw),
        "ana_mk_seed_b64url": b64u(&ana_priv.mk),
        "bob_kx_seed_b64url": b64u(&bob_priv.kx),
        "bob_xw_seed_b64url": b64u(&bob_priv.xw),
        "bob_mk_seed_b64url": b64u(&bob_priv.mk),
        "bob_public_bundle": bob_pub,
        "session_hash_hex": to_hex(&ana.session_hash()),
        "start_envelope_b64": b64(&e0),
        "start_plaintext": "hello bob (pq sealed)",
        "ongoing_envelope_b64": b64(&e1),
        "ongoing_plaintext": "hello ana (sealed ongoing)",
        "safety_number_ana": ana.safety_number(),
        "sealed_state_hex": to_hex(&sealed_state),
        "sealed_state_gen": gen,
        "sealed_state_token_hex": to_hex(&tok),
    })
}

fn build_blob_merkle() -> Value {
    let key = BlobKey::from_parts(arr32(0x71), [0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89]);
    let plaintext = fill_seq(10_000, 0x2a);
    let chunk_size = 4_096u32;
    let (desc, car_bytes) = pack_encrypted_blob_to_car(&plaintext, &key, chunk_size).expect("car");
    let leaves: Vec<Vec<u8>> = (0..3usize)
        .map(|i| {
            let start = i * chunk_size as usize;
            let end = (start + chunk_size as usize).min(plaintext.len());
            ap2p_core::blob::encrypt_chunk(
                &key,
                chunk_size,
                plaintext.len() as u64,
                i as u32,
                i == 2,
                &plaintext[start..end],
            )
            .expect("chunk")
        })
        .collect();
    let root = merkle_root(&leaves);
    let proof1 = merkle_proof(&leaves, 1).expect("proof");
    let proof1_bytes = encode_merkle_proof(&proof1).expect("proof bytes");
    let sample_cid = cidv1_raw_from_bytes(b"ap2p-merkle-vector");
    let ap2f = Ap2fFrame {
        kind: Ap2fKind::Chunk,
        transfer_id: arr16(0x90),
        index: 1,
        total: 3,
        target_peer: Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0".into()),
        body: proof1_bytes.clone(),
    };
    let ap2f_wire = encode_ap2f_frame(&ap2f).expect("ap2f");
    json!({
        "version": 1,
        "chunk_size": chunk_size,
        "key_b64url": key.to_b64url(),
        "plaintext_hex": to_hex(&plaintext),
        "descriptor": desc,
        "car_sha256_hex": to_hex(&{
            use sha2::Digest as _;
            sha2::Sha256::digest(&car_bytes)
        }),
        "car_len": car_bytes.len(),
        "merkle_root_b64url": b64u(&root),
        "chunk_1_ct_b64": b64(&leaves[1]),
        "chunk_1_proof_hex": to_hex(&proof1_bytes),
        "sample_raw_cid_base32": cidv1_to_base32(&sample_cid),
        "sample_raw_cid_hex": to_hex(&sample_cid),
        "ap2f_sample_hex": to_hex(&ap2f_wire),
    })
}

fn build_delegation() -> Value {
    let cfg = NamespaceConfig::new("example/app-v1").expect("cfg");
    let secret = RoomSecret::from_bytes(fill_seq(32, 0x10)).expect("secret");
    let room_id = derive_room_id(&secret, &cfg);
    let peer_a = "00112233445566778899aabbccddeeff";
    let issued_at = 1_750_000_000u64;
    let expires_at = 1_781_536_000u64;
    let now_s = 1_750_001_000u64;

    let root = HybridIdentity::from_seed(&arr32(0xc1), &cfg);
    let dev1 = HybridIdentity::from_seed(&arr32(0xc2), &cfg);
    let dev2 = HybridIdentity::from_seed(&arr32(0xc3), &cfg);

    let req1 = dev1
        .create_device_link_request_deterministic(&cfg, "phone-1", &arr16(0xd1), &arr32(0xd2))
        .expect("link req1");
    let pairing_sn = pairing_safety_number(&cfg, root.ed_pub(), root.mldsa_pub(), &req1)
        .expect("pairing safety");
    let cert1 = root
        .issue_delegation_cert_deterministic(
            &cfg,
            &req1,
            1,
            issued_at,
            expires_at,
            CAP_ALL,
            &arr32(0xd3),
        )
        .expect("cert1");
    let cert1_hash = delegation_cert_hash(&cfg, &cert1).expect("cert1 hash");
    let dev1_del = dev1
        .clone()
        .with_delegation(&cfg, cert1.clone())
        .expect("dev1 delegated");

    let req2 = dev2
        .create_device_link_request_deterministic(&cfg, "browser-2", &arr16(0xd4), &arr32(0xd5))
        .expect("link req2");
    let cert2 = root
        .issue_delegation_cert_deterministic(
            &cfg,
            &req2,
            2,
            issued_at,
            expires_at,
            CAP_ALL,
            &arr32(0xd6),
        )
        .expect("cert2");
    let cert2_room_only = root
        .issue_delegation_cert_deterministic(
            &cfg,
            &req2,
            3,
            issued_at,
            expires_at,
            CAP_ROOM,
            &arr32(0xd7),
        )
        .expect("cert2 room only");

    let kem = EphemeralRoomKem::from_seed(arr32(0x31));
    let assertion = dev1_del
        .assert_for_room_deterministic(&cfg, &room_id, peer_a, kem.public_bytes(), &arr32(0xd8))
        .expect("delegated assertion");

    let ana_priv = PrivateBundle::from_seeds(arr32(0xe1), arr32(0xe2), fill_seq(64, 0xe3).try_into().unwrap());
    let bob_priv = PrivateBundle::from_seeds(arr32(0xe4), arr32(0xe5), fill_seq(64, 0xe6).try_into().unwrap());
    let dev2_del = dev2.clone().with_delegation(&cfg, cert2.clone()).expect("dev2 del");
    let ana_bid = dev1_del
        .sign_bundle_deterministic(
            &cfg,
            &x25519_public(&ana_priv.kx),
            &xwing_public(&ana_priv.xw),
            &mlkem1024_public(&ana_priv.mk),
            &arr32(0xe7),
        )
        .expect("ana bid");
    let bob_bid = dev2_del
        .sign_bundle_deterministic(
            &cfg,
            &x25519_public(&bob_priv.kx),
            &xwing_public(&bob_priv.xw),
            &mlkem1024_public(&bob_priv.mk),
            &arr32(0xe8),
        )
        .expect("bob bid");
    let bob_pub = bob_priv.public_bundle(Some(bob_bid.clone()));
    let context = "delegated-dm/v1";
    let begin_seeds = BeginSeeds {
        ek: arr32(0xf1),
        xw_encap: fill_seq(64, 0xf2).try_into().unwrap(),
        mk_encap: arr32(0xf3),
        dh_ratchet: arr32(0xf4),
        kem_ratchet: arr32(0xf5),
    };
    let mut ana = Session::begin_with_seeds_at(
        &cfg,
        &ana_priv,
        Some(ana_bid.clone()),
        &bob_pub,
        context,
        Some(now_s),
        None,
        &begin_seeds,
    )
    .expect("delegated begin");
    let start_env = ana
        .seal_with_nonce(Some((&bob_pub, context)), b"hello delegated", &arr16(0xf6))
        .expect("delegated start");
    let (mut bob, _) = Session::accept_at(
        &cfg,
        &bob_priv,
        Some(bob_bid),
        &start_env,
        context,
        Some(now_s),
        None,
    )
    .expect("delegated accept");
    bob.prepare_responder_turn_with_seeds(&TurnSeeds {
        dh_ratchet: arr32(0xf7),
        kem_ratchet: arr32(0xf8),
        xw_encap: fill_seq(64, 0xf9).try_into().unwrap(),
        auth_encap: fill_seq(64, 0xfa).try_into().unwrap(),
    })
    .expect("turn");
    let ongoing_env = bob
        .seal_with_nonce(None, b"delegated reply", &arr16(0xfb))
        .expect("ongoing");

    let rev_dev1 = root
        .issue_revocation_tombstone_deterministic(
            &cfg,
            1,
            now_s + 100,
            Some(dev1.fingerprint().hex),
            Some(1),
            1,
            &arr32(0xfc),
        )
        .expect("revoke dev1");
    let rev_floor = root
        .issue_revocation_tombstone_deterministic(
            &cfg,
            2,
            now_s + 200,
            None,
            None,
            3,
            &arr32(0xfd),
        )
        .expect("revoke floor");

    let daily_bucket = mailbox_bucket_for_write(now_s, MailboxRotation::DailyUtc { lookback_days: 7 });
    let daily_id = derive_mailbox_room_id(&secret, &cfg, &daily_bucket);
    let daily_key = derive_mailbox_key(&secret, &cfg, &daily_bucket);
    let revoke_inner = json!({ "kind": "revoke", "tombstone": rev_dev1 }).to_string();
    let revoke_blob = seal_mailbox_blob(&cfg, &daily_id, &daily_key, &arr12(0xfe), &revoke_inner)
        .expect("seal revoke blob");

    json!({
        "namespace": cfg.namespace(),
        "room_id": room_id,
        "peer_a": peer_a,
        "now_unix_s": now_s,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "root_fingerprint": root.fingerprint(),
        "root_ed_pub_b64url": b64u(root.ed_pub()),
        "root_mldsa_pub_b64url": b64u(root.mldsa_pub()),
        "device1_fingerprint": dev1.fingerprint(),
        "device2_fingerprint": dev2.fingerprint(),
        "device1_link_request": req1,
        "pairing_safety_number": pairing_sn,
        "cert1": cert1,
        "cert1_hash_hex": to_hex(&cert1_hash),
        "cert2": cert2,
        "cert2_room_only": cert2_room_only,
        "rk_b64url": kem.public_b64url(),
        "delegated_room_assertion": assertion,
        "session_context": context,
        "bob_kx_seed_b64url": b64u(&bob_priv.kx),
        "bob_xw_seed_b64url": b64u(&bob_priv.xw),
        "bob_mk_seed_b64url": b64u(&bob_priv.mk),
        "bob_public_bundle": bob_pub,
        "ana_public_bundle": ana_priv.public_bundle(Some(ana_bid)),
        "session_start_envelope_b64": b64(&start_env),
        "session_ongoing_envelope_b64": b64(&ongoing_env),
        "session_hash_hex": to_hex(&ana.session_hash()),
        "session_safety_number": ana.safety_number(),
        "revoke_device1": rev_dev1,
        "revoke_floor_3": rev_floor,
        "mailbox_bucket": daily_bucket,
        "mailbox_room_id": daily_id,
        "mailbox_key_b64": b64(&*daily_key),
        "mailbox_revoke_blob_hex": to_hex(&revoke_blob),
    })
}

fn build_sframe_media() -> Value {
    let cfg = NamespaceConfig::new("acme-media/v1").expect("cfg");
    let secret = RoomSecret::from_bytes(arr32(0x40).to_vec()).expect("secret");
    let room_id = derive_room_id(&secret, &cfg);
    let peer_a = "00112233445566778899aabbccddeeff";
    let peer_b = "ffeeddccbbaa99887766554433221100";
    let peer_c = "0123456789abcdef0123456789abcdef";

    let id_a = HybridIdentity::from_seed(&arr32(0x51), &cfg);
    let id_b = HybridIdentity::from_seed(&arr32(0x52), &cfg);
    let id_c = HybridIdentity::from_seed(&arr32(0x53), &cfg);
    let rk_a = EphemeralRoomKem::from_seed(arr32(0x61));
    let rk_b = EphemeralRoomKem::from_seed(arr32(0x62));
    let rk_c = EphemeralRoomKem::from_seed(arr32(0x63));

    let fp_a = id_a.fingerprint();
    let fp_b = id_b.fingerprint();
    let fp_c = id_c.fingerprint();
    let commit_a = member_media_commitment(
        peer_a,
        rk_a.public_bytes(),
        Some(&MemberIdentityBind {
            effective_root_fp_hex: &fp_a.hex,
            device_ed_pub: id_a.ed_pub(),
            device_mldsa_pub: id_a.mldsa_pub(),
            cert_hash: None,
        }),
    )
    .expect("commit_a");
    let commit_b = member_media_commitment(
        peer_b,
        rk_b.public_bytes(),
        Some(&MemberIdentityBind {
            effective_root_fp_hex: &fp_b.hex,
            device_ed_pub: id_b.ed_pub(),
            device_mldsa_pub: id_b.mldsa_pub(),
            cert_hash: None,
        }),
    )
    .expect("commit_b");
    let commit_c = member_media_commitment(
        peer_c,
        rk_c.public_bytes(),
        Some(&MemberIdentityBind {
            effective_root_fp_hex: &fp_c.hex,
            device_ed_pub: id_c.ed_pub(),
            device_mldsa_pub: id_c.mldsa_pub(),
            cert_hash: None,
        }),
    )
    .expect("commit_c");

    let peer_sn = compute_peer_safety_number(&cfg, &room_id, &commit_a, &commit_b).expect("peer sn");
    let group_sn =
        compute_group_safety_number(&cfg, &room_id, &[commit_a, commit_b, commit_c])
            .expect("group sn");

    let epoch = [0x12, 0x34, 0x56, 0x78];
    let skey = OutboundSenderKey::from_parts_with_gen(epoch, 1, arr32(0x71), arr32(0x72), 0);
    let media_epoch_secret = *skey.media_secret();
    let epoch_key = derive_media_epoch_key(
        &cfg,
        &room_id,
        peer_a,
        epoch,
        1,
        skey.spk(),
        &commit_a,
        &media_epoch_secret,
    )
    .expect("epoch_key");

    let step0_audio = epoch_key.derive_step_key(0, 0).expect("step0 audio");
    let step1_video = epoch_key.derive_step_key(1, 1).expect("step1 video");
    let kid0_hex = format_u64_hex(step0_audio.kid());
    let kid1_hex = format_u64_hex(step1_video.kid());

    let mut audio_sender = SFrameSender::new(&epoch_key, 0).expect("audio sender");
    let audio_plain = b"opus-frame-0001-payload";
    let audio_meta = b"audio-meta";
    let audio_ct = audio_sender.seal(audio_plain, audio_meta, 0).expect("seal audio");

    let mut video_sender = SFrameSender::new(&epoch_key, 1).expect("video sender");
    let _ = video_sender.ratchet_forward().expect("ratchet video");
    let video_plain = b"\x80\x01\x02\x03vp8-keyframe-payload";
    let video_meta = b"video-meta";
    let video_ct = video_sender.seal(video_plain, video_meta, 4).expect("seal video");

    let hdr_small = encode_sframe_header(3, 5);
    let hdr_large = encode_sframe_header(make_sframe_kid(epoch, 2, 7).expect("kid"), 0x01_00_00_00);
    let nonce_0 = sframe_nonce(step0_audio.salt(), 0);
    let nonce_42 = sframe_nonce(step0_audio.salt(), 42);

    json!({
        "version": 1,
        "namespace": cfg.namespace(),
        "room_id": room_id,
        "peer_a": peer_a,
        "peer_b": peer_b,
        "peer_c": peer_c,
        "epoch_hex": to_hex(&epoch),
        "gen": 1,
        "spk_b64url": b64u(skey.spk()),
        "ck0_hex": to_hex(&arr32(0x71)),
        "media_epoch_secret_hex": to_hex(&media_epoch_secret),
        "commit_a_hex": to_hex(&commit_a),
        "commit_b_hex": to_hex(&commit_b),
        "commit_c_hex": to_hex(&commit_c),
        "peer_safety_number": peer_sn,
        "group_safety_number": group_sn,
        "header_small_hex": to_hex(&hdr_small),
        "header_large_hex": to_hex(&hdr_large),
        "step0_audio": {
            "kid_hex": kid0_hex,
            "key_hex": to_hex(step0_audio.key()),
            "salt_hex": to_hex(step0_audio.salt()),
            "nonce_0_hex": to_hex(&nonce_0),
            "nonce_42_hex": to_hex(&nonce_42),
            "metadata_hex": to_hex(audio_meta),
            "unencrypted_prefix_bytes": 0,
            "plaintext_hex": to_hex(audio_plain),
            "protected_hex": to_hex(&audio_ct),
        },
        "step1_video": {
            "kid_hex": kid1_hex,
            "key_hex": to_hex(step1_video.key()),
            "salt_hex": to_hex(step1_video.salt()),
            "metadata_hex": to_hex(video_meta),
            "unencrypted_prefix_bytes": 4,
            "plaintext_hex": to_hex(video_plain),
            "protected_hex": to_hex(&video_ct),
        },
    })
}

fn all_files() -> Vec<(&'static str, Value)> {
    vec![
        ("padding.json", build_padding()),
        ("room.json", build_room()),
        ("sender-keys.json", build_sender_keys()),
        ("mailbox-rotation.json", build_mailbox_rotation()),
        ("identity.json", build_identity()),
        ("chunking.json", build_chunking()),
        ("ip-privacy.json", build_ip_privacy()),
        ("session.json", build_session()),
        ("blob-merkle.json", build_blob_merkle()),
        ("delegation.json", build_delegation()),
        ("sframe-media.json", build_sframe_media()),
    ]
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 || (args[1] != "--write" && args[1] != "--check") {
        eprintln!("usage: gen_vectors (--write|--check) <dir>");
        std::process::exit(2);
    }
    let dir = Path::new(&args[2]);
    let files = all_files();
    if args[1] == "--write" {
        fs::create_dir_all(dir).expect("create vectors dir");
        for (name, val) in files {
            let text = serde_json::to_string_pretty(&val).expect("pretty json") + "\n";
            fs::write(dir.join(name), text).expect("write vector");
            println!("wrote {}", dir.join(name).display());
        }
    } else {
        for (name, val) in files {
            let expected = serde_json::to_string_pretty(&val).expect("pretty json") + "\n";
            let actual = fs::read_to_string(dir.join(name)).unwrap_or_else(|e| {
                panic!("missing vector file {}: {e}", dir.join(name).display())
            });
            if actual != expected {
                eprintln!("MISMATCH: {}", dir.join(name).display());
                std::process::exit(1);
            }
        }
        println!("vectors check: OK (11 generated files match byte-for-byte)");
    }
}
