use std::fs;
use std::path::Path;

use ap2p_core::chunking::{
    chunk_id, split_into_chunks, ChunkEncoding, ChunkReassembler, ChunkResult, DropReason,
};
use ap2p_core::config::{MailboxRotation, NamespaceConfig};
use ap2p_core::derivations::{
    derive_mailbox_key, derive_mailbox_room_id, derive_pubsub_topic, derive_room_id,
    derive_sig_key, mailbox_buckets_for_read, to_hex, RoomSecret,
};
use ap2p_core::envelope::{open_control, open_mailbox_blob, JsonEnvelope};
use ap2p_core::identity::{
    parse_invite_fragment, verify_identity_assertion, IdentityAssertion, EMOJI64,
};
use ap2p_core::ip_privacy::{
    allows_direct_in_mesh, sanitize_and_validate_sdp, scrub_ice_candidate,
};
use ap2p_core::padding::{pad, padded_length, unpad};
use ap2p_core::pq::{mlkem1024_decaps, mlkem1024_public, xwing_decaps, xwing_public};
use ap2p_core::replay::ReplayWindow;
use ap2p_core::sealed_state::SealedStateGuard;
use ap2p_core::sender_key::{unwrap_skey, EphemeralRoomKem, SkeyMessage};
use ap2p_core::session::{OpenOutcome, PrivateBundle, PublicBundle, Session};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::Value;

fn vectors_dir() -> &'static Path {
    let primary = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors"));
    if primary.exists() {
        return primary;
    }
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/vectors"))
}

fn load(name: &str) -> Value {
    let text = fs::read_to_string(vectors_dir().join(name)).expect("read vector");
    serde_json::from_str(&text).expect("parse vector")
}

fn from_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn pq_matches_cryptokit_vectors() {
    let v = load("pq-cryptokit.json");
    let xw_seed: [u8; 32] = STANDARD
        .decode(v["xwing_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let xw_pub: Vec<u8> = STANDARD.decode(v["xwing_pub"].as_str().unwrap()).unwrap();
    let xw_ct: [u8; 1120] = STANDARD
        .decode(v["xwing_ct"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let xw_ss: Vec<u8> = STANDARD.decode(v["xwing_ss"].as_str().unwrap()).unwrap();

    assert_eq!(xwing_public(&xw_seed).as_slice(), xw_pub.as_slice());
    assert_eq!(
        xwing_decaps(&xw_seed, &xw_ct).unwrap().as_slice(),
        xw_ss.as_slice()
    );

    let mk_seed: [u8; 64] = STANDARD
        .decode(v["mlkem1024_seed"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mk_pub: Vec<u8> = STANDARD
        .decode(v["mlkem1024_pub"].as_str().unwrap())
        .unwrap();
    let mk_ct: [u8; 1568] = STANDARD
        .decode(v["mlkem1024_ct"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mk_ss: Vec<u8> = STANDARD
        .decode(v["mlkem1024_ss"].as_str().unwrap())
        .unwrap();

    assert_eq!(mlkem1024_public(&mk_seed).as_slice(), mk_pub.as_slice());
    assert_eq!(
        mlkem1024_decaps(&mk_seed, &mk_ct).unwrap().as_slice(),
        mk_ss.as_slice()
    );
}

#[test]
fn padding_vectors() {
    let v = load("padding.json");
    for case in v["cases"].as_array().unwrap() {
        let n = case["input_len"].as_u64().unwrap() as usize;
        let expected = case["padded_len"].as_u64().unwrap() as usize;
        assert_eq!(padded_length(n), Some(expected));
        if let Some(hex) = case["sample_hex"].as_str() {
            let expected_bytes = from_hex(hex);
            let data: Vec<u8> = (0..n).map(|i| 0x31u8.wrapping_add(i as u8)).collect();
            assert_eq!(pad(&data), expected_bytes);
            assert_eq!(unpad(&expected_bytes), Some(data));
        }
    }
    for bad_len in v["invalid_lengths"].as_array().unwrap() {
        let n = bad_len.as_u64().unwrap() as usize;
        assert_eq!(unpad(&vec![0x80; n]), None);
    }
}

#[test]
fn room_vectors_and_replay() {
    let v = load("room.json");
    let secret = RoomSecret::from_b64url(v["secret_b64url"].as_str().unwrap()).unwrap();
    let peer_a = v["peer_a"].as_str().unwrap();
    let mut ids = Vec::new();
    for d in v["derivations"].as_array().unwrap() {
        let cfg = NamespaceConfig::new(d["namespace"].as_str().unwrap()).unwrap();
        let rid = derive_room_id(&secret, &cfg);
        assert_eq!(rid, d["room_id"].as_str().unwrap());
        assert_eq!(
            to_hex(&*derive_sig_key(&secret, &cfg, peer_a).unwrap()),
            d["k_sig_a_hex"].as_str().unwrap()
        );
        assert_eq!(
            derive_pubsub_topic(&secret, &cfg),
            d["pubsub_topic"].as_str().unwrap()
        );
        assert_eq!(
            derive_mailbox_room_id(&secret, &cfg, "static"),
            d["mailbox_room_id_static"].as_str().unwrap()
        );
        ids.push(rid);
    }
    assert_ne!(ids[0], ids[1], "different namespaces must isolate room_id");

    let ctrl = &v["control"];
    let cfg = NamespaceConfig::new(ctrl["namespace"].as_str().unwrap()).unwrap();
    let room_id = ctrl["room_id"].as_str().unwrap();
    let from = ctrl["from"].as_str().unwrap();
    let to = ctrl["to"].as_str().unwrap();
    let k_sig = derive_sig_key(&secret, &cfg, from).unwrap();
    let env0 = JsonEnvelope::from_json_str(ctrl["hello_envelope"].as_str().unwrap()).unwrap();
    let env1 = JsonEnvelope::from_json_str(ctrl["restart_envelope"].as_str().unwrap()).unwrap();

    let mut replay = ReplayWindow::new();
    let mut tampered = env0.clone();
    let mut raw_ct = STANDARD.decode(&tampered.ct).unwrap();
    raw_ct[0] ^= 1;
    tampered.ct = STANDARD.encode(raw_ct);
    assert!(open_control(&cfg, room_id, from, to, &k_sig, &tampered, &mut replay, 32).is_none());
    // Tampered packet must NOT have mutated replay window; real env0 still opens.
    assert!(open_control(&cfg, room_id, from, to, &k_sig, &env0, &mut replay, 32).is_some());
    // Replay of env0 is rejected.
    assert!(open_control(&cfg, room_id, from, to, &k_sig, &env0, &mut replay, 32).is_none());
    // env1 opens; wrong recipient AAD fails.
    assert!(open_control(&cfg, room_id, from, from, &k_sig, &env1, &mut replay, 32).is_none());
    assert!(open_control(&cfg, room_id, from, to, &k_sig, &env1, &mut replay, 32).is_some());
}

#[test]
fn sender_key_vectors_and_late_joiner() {
    let v = load("sender-keys.json");
    let cfg = NamespaceConfig::new(v["namespace"].as_str().unwrap()).unwrap();
    let room_id = v["room_id"].as_str().unwrap();
    let from = v["from"].as_str().unwrap();
    let to = v["to"].as_str().unwrap();
    let rk_seed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(v["receiver_rk_seed_b64url"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let kem = EphemeralRoomKem::from_seed(rk_seed);
    let skey: SkeyMessage = serde_json::from_value(v["skey"].clone()).unwrap();
    let mut recv = unwrap_skey(&cfg, room_id, from, to, &kem, &skey).unwrap();

    // Out-of-order open: open msg1 before msg0.
    let e0 = JsonEnvelope::from_json_str(v["msg0_envelope"].as_str().unwrap()).unwrap();
    let e1 = JsonEnvelope::from_json_str(v["msg1_envelope"].as_str().unwrap()).unwrap();
    assert_eq!(
        std::str::from_utf8(&recv.open_data_json(&cfg, room_id, from, &e1).unwrap()).unwrap(),
        v["msg1_plaintext"].as_str().unwrap()
    );
    assert_eq!(
        std::str::from_utf8(&recv.open_data_json(&cfg, room_id, from, &e0).unwrap()).unwrap(),
        v["msg0_plaintext"].as_str().unwrap()
    );
    let bin = from_hex(v["bin_envelope_hex"].as_str().unwrap());
    assert_eq!(
        recv.open_data_binary(&cfg, room_id, from, &bin)
            .unwrap()
            .as_slice(),
        from_hex(v["bin_plaintext_hex"].as_str().unwrap()).as_slice()
    );

    // Late joiner cannot open earlier frames, only msg3+.
    let late_skey: SkeyMessage = serde_json::from_value(v["late_skey"].clone()).unwrap();
    let mut late = unwrap_skey(&cfg, room_id, from, to, &kem, &late_skey).unwrap();
    assert!(late.open_data_json(&cfg, room_id, from, &e0).is_none());
    let e3 = JsonEnvelope::from_json_str(v["msg3_envelope"].as_str().unwrap()).unwrap();
    assert_eq!(
        std::str::from_utf8(&late.open_data_json(&cfg, room_id, from, &e3).unwrap()).unwrap(),
        v["msg3_plaintext"].as_str().unwrap()
    );
}

#[test]
fn mailbox_rotation_vectors() {
    let v = load("mailbox-rotation.json");
    let cfg = NamespaceConfig::new(v["namespace"].as_str().unwrap()).unwrap();
    let secret = RoomSecret::from_b64url(v["secret_b64url"].as_str().unwrap()).unwrap();
    let midday = v["midday_unix_s"].as_u64().unwrap();
    let midnight = v["near_midnight_unix_s"].as_u64().unwrap();
    assert_eq!(
        mailbox_buckets_for_read(midday, MailboxRotation::DailyUtc { lookback_days: 3 }),
        v["midday_read_buckets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(
        mailbox_buckets_for_read(midnight, MailboxRotation::DailyUtc { lookback_days: 2 }),
        v["midnight_read_buckets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    );
    let bucket = v["daily_bucket"].as_str().unwrap();
    let daily_id = derive_mailbox_room_id(&secret, &cfg, bucket);
    let k_mbx = derive_mailbox_key(&secret, &cfg, bucket);
    let blob = from_hex(v["blob_hex"].as_str().unwrap());
    let val = open_mailbox_blob(&cfg, &daily_id, &k_mbx, &blob, 32).unwrap();
    let expected: Value = serde_json::from_str(v["inner_json"].as_str().unwrap()).unwrap();
    assert_eq!(val, expected);
}

#[test]
fn identity_vectors_and_partial_sig_rejection() {
    let v = load("identity.json");
    let cfg = NamespaceConfig::new(v["namespace"].as_str().unwrap()).unwrap();
    let assertion: IdentityAssertion = serde_json::from_value(v["assertion"].clone()).unwrap();
    let room_id = v["room_id"].as_str().unwrap();
    let peer_id = v["peer_id"].as_str().unwrap();
    let rk: [u8; 1216] = URL_SAFE_NO_PAD
        .decode(v["rk_b64url"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let fp = verify_identity_assertion(&cfg, room_id, peer_id, &rk, &assertion).unwrap();
    assert_eq!(fp.hex, v["fingerprint_hex"].as_str().unwrap());
    assert_eq!(fp.emoji, v["fingerprint_emoji"].as_str().unwrap());
    assert_eq!(EMOJI64.iter().filter(|e| e.contains('\u{fe0f}')).count(), 6);

    // Wrong rk MUST fail verification (ephemeral KEM binding).
    let mut wrong_rk = rk;
    wrong_rk[0] ^= 1;
    assert!(verify_identity_assertion(&cfg, room_id, peer_id, &wrong_rk, &assertion).is_none());

    // Flip 1 byte in ML-DSA-65 sig: Ed25519 still valid, but dual verification MUST fail.
    let mut bad_ml = assertion.clone();
    let mut sig = STANDARD.decode(&bad_ml.mldsa_sig).unwrap();
    sig[10] ^= 1;
    bad_ml.mldsa_sig = STANDARD.encode(sig);
    assert!(verify_identity_assertion(&cfg, room_id, peer_id, &rk, &bad_ml).is_none());

    // Flip 1 byte in Ed25519 sig: MUST fail.
    let mut bad_ed = assertion;
    let mut esig = STANDARD.decode(&bad_ed.ed_sig).unwrap();
    esig[0] ^= 1;
    bad_ed.ed_sig = STANDARD.encode(esig);
    assert!(verify_identity_assertion(&cfg, room_id, peer_id, &rk, &bad_ed).is_none());

    // Invites
    assert!(parse_invite_fragment(v["invite_bare"].as_str().unwrap(), None).is_some());
    assert!(parse_invite_fragment(v["invite_named_k"].as_str().unwrap(), Some("k")).is_some());
    assert!(parse_invite_fragment(v["invite_named_k"].as_str().unwrap(), None).is_none());
}

#[test]
fn chunking_vectors_and_bounds() {
    let v = load("chunking.json");
    let payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
    let chunks = split_into_chunks(ChunkEncoding::Bin, &payload, 4096);
    assert_eq!(
        chunk_id(ChunkEncoding::Bin, chunks.len() as u32, &payload),
        v["chunk_id"].as_str().unwrap()
    );

    let mut re = ChunkReassembler::new(8, 8 * 1024 * 1024, 60_000);
    assert_eq!(re.push(0, &chunks[2]), ChunkResult::Pending);
    assert_eq!(re.push(1, &chunks[2]), ChunkResult::DuplicateIgnored);
    assert_eq!(re.push(2, &chunks[0]), ChunkResult::Pending);
    match re.push(3, &chunks[1]) {
        ChunkResult::Complete { payload: out, .. } => assert_eq!(out, payload),
        other => panic!("expected complete, got {other:?}"),
    }

    // Conflicting slice drops assembly.
    assert_eq!(re.push(10, &chunks[0]), ChunkResult::Pending);
    let mut bad = chunks[0].clone();
    bad.d = STANDARD.encode(b"conflict");
    assert_eq!(
        re.push(11, &bad),
        ChunkResult::Dropped {
            id: chunks[0].id.clone(),
            reason: DropReason::Conflict
        }
    );
}

#[test]
fn ip_privacy_vectors() {
    let v = load("ip-privacy.json");
    let c = &v["candidates"];
    assert!(c["host_v4_dropped"].as_bool().unwrap());
    assert!(c["srflx_v4_dropped"].as_bool().unwrap());
    assert_eq!(
        scrub_ice_candidate(c["relay_v4_in"].as_str().unwrap(), false).unwrap(),
        c["relay_v4_out"].as_str().unwrap()
    );
    assert_eq!(
        scrub_ice_candidate(c["relay_v6_in"].as_str().unwrap(), false).unwrap(),
        c["relay_v6_out"].as_str().unwrap()
    );
    let sanitized = sanitize_and_validate_sdp(v["sdp"]["raw"].as_str().unwrap(), false).unwrap();
    assert_eq!(
        sanitized,
        v["sdp"]["sanitized_relay_only"].as_str().unwrap()
    );
    assert!(!sanitized.contains("192.168.1.42"));
    assert!(!sanitized.contains("203.0.113.9"));
    assert!(sanitized.contains("c=IN IP4 0.0.0.0"));
    assert!(sanitized.contains("raddr 0.0.0.0 rport 0"));

    let members: Vec<String> = v["mesh"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect();
    assert!(allows_direct_in_mesh(
        &members[0],
        &members[1],
        &members,
        Some(1)
    ));
    assert!(!allows_direct_in_mesh(
        &members[0],
        &members[2],
        &members,
        Some(1)
    ));
}

#[test]
fn session_vectors_and_dos_rejections() {
    let v = load("session.json");
    let cfg = NamespaceConfig::new(v["namespace"].as_str().unwrap()).unwrap();
    let context = v["context"].as_str().unwrap();
    let bob_priv = PrivateBundle::from_seeds(
        URL_SAFE_NO_PAD
            .decode(v["bob_kx_seed_b64url"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        URL_SAFE_NO_PAD
            .decode(v["bob_xw_seed_b64url"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        URL_SAFE_NO_PAD
            .decode(v["bob_mk_seed_b64url"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let e0 = STANDARD
        .decode(v["start_envelope_b64"].as_str().unwrap())
        .unwrap();
    let e1 = STANDARD
        .decode(v["ongoing_envelope_b64"].as_str().unwrap())
        .unwrap();

    let bob_pub_val: PublicBundle = serde_json::from_value(v["bob_public_bundle"].clone()).unwrap();
    let bob_bid = bob_pub_val.id.clone();

    // Stage-1 pre_tag mismatch rejects immediately.
    let mut bad_pre = e0.clone();
    bad_pre[50] ^= 0xff;
    assert!(Session::accept(&cfg, &bob_priv, bob_bid.clone(), &bad_pre, context).is_none());
    // Wrong context fails Stage-1 pre_tag.
    assert!(Session::accept(&cfg, &bob_priv, bob_bid.clone(), &e0, "wrong/context").is_none());
    // Stage-2 start header AEAD tamper rejects before PQ decapsulation.
    let mut bad_hdr = e0.clone();
    bad_hdr[65] ^= 0x01;
    assert!(Session::accept(&cfg, &bob_priv, bob_bid.clone(), &bad_hdr, context).is_none());

    let (bob, got0) = Session::accept(&cfg, &bob_priv, bob_bid, &e0, context).unwrap();
    assert_eq!(got0, v["start_plaintext"].as_str().unwrap().as_bytes());
    assert_eq!(
        to_hex(&bob.session_hash()),
        v["session_hash_hex"].as_str().unwrap()
    );
    let expected_sn: Vec<String> = v["safety_number_ana"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    assert_eq!(bob.safety_number(), expected_sn);
    assert!(bob.peer_identity().is_some());

    // Tampered bundle identity signature rejected.
    let mut bob_pub = bob_pub_val;
    let mut bid = bob_pub.id.clone().unwrap();
    let mut sig = STANDARD.decode(&bid.mldsa_sig).unwrap();
    sig[0] ^= 1;
    bid.mldsa_sig = STANDARD.encode(sig);
    bob_pub.id = Some(bid);
    let ana_priv = PrivateBundle::from_seeds([1u8; 32], [2u8; 32], [3u8; 64]);
    let mut rng = TestRng(1);
    assert!(Session::begin(&cfg, &ana_priv, None, &bob_pub, context, &mut rng).is_none());

    // Import sealed Ana session and open Bob's ongoing envelope e1.
    let sealed_ana = from_hex(v["sealed_state_hex"].as_str().unwrap());
    let storage_key: [u8; 32] = (0..32u8)
        .map(|i| 0xaau8.wrapping_add(i))
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let (mut imported_ana, _guard) =
        Session::import_sealed(&cfg, &storage_key, &sealed_ana, &SealedStateGuard::new()).unwrap();
    assert_eq!(
        imported_ana.open(&e1, &mut rng),
        OpenOutcome::Opened(v["ongoing_plaintext"].as_str().unwrap().as_bytes().to_vec())
    );
    assert_eq!(imported_ana.open(&e1, &mut rng), OpenOutcome::Again);
}

#[test]
fn blob_merkle_vectors() {
    use ap2p_core::blob::{
        cidv1_from_base32, cidv1_raw_from_bytes, cidv1_to_base32, decode_ap2f_frame,
        decode_merkle_proof, pack_encrypted_blob_to_car, unpack_and_decrypt_car,
        verify_merkle_proof, Ap2fKind, BlobDescriptor, BlobKey, MAX_CAR_BYTES,
    };
    let v = load("blob-merkle.json");
    let key = BlobKey::from_b64url(v["key_b64url"].as_str().unwrap()).unwrap();
    let plaintext = from_hex(v["plaintext_hex"].as_str().unwrap());
    let chunk_size = v["chunk_size"].as_u64().unwrap() as u32;
    let (desc, car_bytes) = pack_encrypted_blob_to_car(&plaintext, &key, chunk_size).unwrap();
    let expected_desc: BlobDescriptor = serde_json::from_value(v["descriptor"].clone()).unwrap();
    assert_eq!(desc, expected_desc);
    assert_eq!(car_bytes.len(), v["car_len"].as_u64().unwrap() as usize);
    let dec = unpack_and_decrypt_car(&car_bytes, &desc, MAX_CAR_BYTES).unwrap();
    assert_eq!(dec, plaintext);

    let root: [u8; 32] = URL_SAFE_NO_PAD
        .decode(v["merkle_root_b64url"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let ct1 = STANDARD.decode(v["chunk_1_ct_b64"].as_str().unwrap()).unwrap();
    let proof1 = decode_merkle_proof(&from_hex(v["chunk_1_proof_hex"].as_str().unwrap())).unwrap();
    assert!(verify_merkle_proof(&ct1, &proof1, &root));
    assert!(!verify_merkle_proof(b"wrong", &proof1, &root));

    let sample_cid = cidv1_raw_from_bytes(b"ap2p-merkle-vector");
    assert_eq!(to_hex(&sample_cid), v["sample_raw_cid_hex"].as_str().unwrap());
    assert_eq!(
        cidv1_to_base32(&sample_cid),
        v["sample_raw_cid_base32"].as_str().unwrap()
    );
    assert_eq!(
        cidv1_from_base32(v["sample_raw_cid_base32"].as_str().unwrap()).unwrap(),
        sample_cid
    );

    let ap2f = decode_ap2f_frame(&from_hex(v["ap2f_sample_hex"].as_str().unwrap())).unwrap();
    assert_eq!(ap2f.kind, Ap2fKind::Chunk);
    assert_eq!(ap2f.index, 1);
    assert_eq!(ap2f.total, 3);
    assert_eq!(
        ap2f.target_peer.as_deref(),
        Some("0f1e2d3c4b5a69788796a5b4c3d2e1f0")
    );
    assert!(ap2p_core::blob::verify_blob_plaintext(&desc, &plaintext));
}

#[test]
fn delegation_vectors_and_security_invariants() {
    use ap2p_core::delegation::{
        delegation_cert_hash, pairing_safety_number, verify_delegation_cert,
        verify_device_link_request, verify_revocation_tombstone, DelegationCert, DeviceLinkRequest,
        RevocationStore, RevocationTombstone, CAP_ROOM, CAP_SESSION,
    };
    use ap2p_core::identity::{verify_identity_assertion_at, Fingerprint, HybridIdentity};

    let v = load("delegation.json");
    let cfg = NamespaceConfig::new(v["namespace"].as_str().unwrap()).unwrap();
    let room_id = v["room_id"].as_str().unwrap();
    let peer_a = v["peer_a"].as_str().unwrap();
    let now_s = v["now_unix_s"].as_u64().unwrap();
    let expires_at = v["expires_at"].as_u64().unwrap();
    let rk: [u8; 1216] = URL_SAFE_NO_PAD
        .decode(v["rk_b64url"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    let req1: DeviceLinkRequest = serde_json::from_value(v["device1_link_request"].clone()).unwrap();
    let cert1: DelegationCert = serde_json::from_value(v["cert1"].clone()).unwrap();
    let cert2: DelegationCert = serde_json::from_value(v["cert2"].clone()).unwrap();
    let cert2_room: DelegationCert = serde_json::from_value(v["cert2_room_only"].clone()).unwrap();
    let assertion: IdentityAssertion =
        serde_json::from_value(v["delegated_room_assertion"].clone()).unwrap();
    let root_fp: Fingerprint = serde_json::from_value(v["root_fingerprint"].clone()).unwrap();
    let dev1_fp: Fingerprint = serde_json::from_value(v["device1_fingerprint"].clone()).unwrap();
    let rev1: RevocationTombstone = serde_json::from_value(v["revoke_device1"].clone()).unwrap();
    let rev_floor: RevocationTombstone = serde_json::from_value(v["revoke_floor_3"].clone()).unwrap();

    // PoP verification & 60-digit pairing safety number.
    assert!(verify_device_link_request(&cfg, &req1).is_some());
    let root_ed: [u8; 32] = URL_SAFE_NO_PAD
        .decode(v["root_ed_pub_b64url"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let root_ml: [u8; 1952] = URL_SAFE_NO_PAD
        .decode(v["root_mldsa_pub_b64url"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let expected_pair_sn: Vec<String> = v["pairing_safety_number"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        pairing_safety_number(&cfg, &root_ed, &root_ml, &req1).unwrap(),
        expected_pair_sn
    );

    // 1-bit PoP flip rejects both Ed25519 and ML-DSA-65.
    let mut bad_pop_ed = req1.clone();
    let mut es = STANDARD.decode(&bad_pop_ed.pop_ed_sig).unwrap();
    es[0] ^= 1;
    bad_pop_ed.pop_ed_sig = STANDARD.encode(es);
    assert!(verify_device_link_request(&cfg, &bad_pop_ed).is_none());
    let mut bad_pop_ml = req1.clone();
    let mut ms = STANDARD.decode(&bad_pop_ml.pop_mldsa_sig).unwrap();
    ms[5] ^= 1;
    bad_pop_ml.pop_mldsa_sig = STANDARD.encode(ms);
    assert!(verify_device_link_request(&cfg, &bad_pop_ml).is_none());

    // Cert hash & capability enforcement & expiry.
    assert_eq!(
        to_hex(&delegation_cert_hash(&cfg, &cert1).unwrap()),
        v["cert1_hash_hex"].as_str().unwrap()
    );
    assert!(verify_delegation_cert(&cfg, &cert1, CAP_ROOM, Some(now_s), None).is_some());
    assert!(verify_delegation_cert(&cfg, &cert1, CAP_ROOM, Some(expires_at), None).is_none());
    assert!(verify_delegation_cert(&cfg, &cert2_room, CAP_ROOM, Some(now_s), None).is_some());
    assert!(verify_delegation_cert(&cfg, &cert2_room, CAP_SESSION, Some(now_s), None).is_none());

    // Self-delegation, partial key overlap, and transitive sub-delegation must fail.
    let seq32 = |start: u8| -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = start.wrapping_add(i as u8);
        }
        out
    };
    let root_id = HybridIdentity::from_seed(&seq32(0xc1), &cfg);
    let mut rng = TestRng(77);
    let self_req = root_id
        .create_device_link_request(&cfg, "self", &mut rng)
        .unwrap();
    assert!(root_id
        .issue_delegation_cert(&cfg, &self_req, 9, now_s, expires_at, CAP_ROOM, &mut rng)
        .is_err());
    let dev1_del = HybridIdentity::from_seed(&seq32(0xc2), &cfg)
        .with_delegation(&cfg, cert1.clone())
        .unwrap();
    let dev2_req = HybridIdentity::from_seed(&seq32(0xc3), &cfg)
        .create_device_link_request(&cfg, "d2", &mut rng)
        .unwrap();
    assert!(dev1_del
        .issue_delegation_cert(&cfg, &dev2_req, 10, now_s, expires_at, CAP_ROOM, &mut rng)
        .is_err());

    // Delegated room assertion reports root fingerprint, rejects stripping & cert swap.
    let (_, _, eff_fp, del_info) =
        verify_identity_assertion_at(&cfg, room_id, peer_a, &rk, &assertion, Some(now_s), None)
            .unwrap();
    assert_eq!(eff_fp, root_fp);
    assert_eq!(del_info.unwrap().device, dev1_fp);
    let mut stripped = assertion.clone();
    stripped.delegation = None;
    assert!(
        verify_identity_assertion_at(&cfg, room_id, peer_a, &rk, &stripped, Some(now_s), None)
            .is_none()
    );
    let mut swapped = assertion.clone();
    swapped.delegation = Some(cert2.clone());
    assert!(
        verify_identity_assertion_at(&cfg, room_id, peer_a, &rk, &swapped, Some(now_s), None)
            .is_none()
    );

    // Delegated 1:1 session accept + ongoing open + safety number + expiry + revocation.
    let bob_priv = PrivateBundle::from_seeds(
        URL_SAFE_NO_PAD
            .decode(v["bob_kx_seed_b64url"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        URL_SAFE_NO_PAD
            .decode(v["bob_xw_seed_b64url"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        URL_SAFE_NO_PAD
            .decode(v["bob_mk_seed_b64url"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let bob_pub: PublicBundle = serde_json::from_value(v["bob_public_bundle"].clone()).unwrap();
    let ctx = v["session_context"].as_str().unwrap();
    let start_env = STANDARD
        .decode(v["session_start_envelope_b64"].as_str().unwrap())
        .unwrap();
    let (bob, pt) = Session::accept_at(
        &cfg,
        &bob_priv,
        bob_pub.id.clone(),
        &start_env,
        ctx,
        Some(now_s),
        None,
    )
    .unwrap();
    assert_eq!(pt, b"hello delegated");
    assert_eq!(
        to_hex(&bob.session_hash()),
        v["session_hash_hex"].as_str().unwrap()
    );
    let expected_sn: Vec<String> = v["session_safety_number"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    assert_eq!(bob.safety_number(), expected_sn);
    assert_eq!(bob.peer_identity(), Some(&root_fp));
    assert_eq!(bob.peer_delegation().unwrap().device, dev1_fp);
    // Expired cert rejected at session accept.
    assert!(Session::accept_at(
        &cfg,
        &bob_priv,
        bob_pub.id.clone(),
        &start_env,
        ctx,
        Some(expires_at),
        None,
    )
    .is_none());

    // Revocation monotonicity & store persistence.
    assert_eq!(verify_revocation_tombstone(&cfg, &rev1), Some(root_fp.clone()));
    let mut store = RevocationStore::new();
    assert!(store.ingest(&cfg, &rev1).unwrap());
    assert!(!store.ingest(&cfg, &rev1).unwrap());
    assert!(store.is_cert_revoked(&cfg, &cert1));
    assert!(!store.is_cert_revoked(&cfg, &cert2));
    assert!(verify_identity_assertion_at(
        &cfg,
        room_id,
        peer_a,
        &rk,
        &assertion,
        Some(now_s),
        Some(&store)
    )
    .is_none());
    assert!(Session::accept_at(
        &cfg,
        &bob_priv,
        bob_pub.id.clone(),
        &start_env,
        ctx,
        Some(now_s),
        Some(&store),
    )
    .is_none());
    assert!(store.ingest(&cfg, &rev_floor).unwrap());
    assert_eq!(store.min_valid_serial(&root_fp.hex), 3);
    assert!(store.is_cert_revoked(&cfg, &cert2));
    // Replaying older tombstone rev1 cannot lower min_valid_serial!
    assert!(!store.ingest(&cfg, &rev1).unwrap());
    assert_eq!(store.min_valid_serial(&root_fp.hex), 3);
    let roundtripped = RevocationStore::from_json(&cfg, &store.to_json().unwrap()).unwrap();
    assert_eq!(roundtripped.min_valid_serial(&root_fp.hex), 3);
    assert!(roundtripped.is_cert_revoked(&cfg, &cert1));
    assert!(roundtripped.is_cert_revoked(&cfg, &cert2));

    // Mailbox 0x02 revoke blob vector check.
    let mbx_id = v["mailbox_room_id"].as_str().unwrap();
    let mbx_key: [u8; 32] = STANDARD
        .decode(v["mailbox_key_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let blob = from_hex(v["mailbox_revoke_blob_hex"].as_str().unwrap());
    let opened = open_mailbox_blob(&cfg, mbx_id, &mbx_key, &blob, 32).unwrap();
    assert_eq!(opened["kind"], "revoke");
    let opened_tomb: RevocationTombstone =
        serde_json::from_value(opened["tombstone"].clone()).unwrap();
    assert_eq!(opened_tomb, rev1);
}

struct TestRng(u64);
impl ap2p_core::EntropySource for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 32) as u8;
        }
    }
}

#[test]
fn sframe_media_vectors() {
    use ap2p_core::media::{
        compute_group_safety_number, compute_peer_safety_number, decode_sframe_header,
        derive_media_epoch_key, encode_sframe_header, format_u64_hex, make_sframe_kid,
        parse_u64_hex, sframe_nonce, split_sframe_kid, SFrameReceiver, SFrameSender,
    };
    let v = load("sframe-media.json");
    let cfg = NamespaceConfig::new(v["namespace"].as_str().unwrap()).unwrap();
    let room_id = v["room_id"].as_str().unwrap();
    let peer_a = v["peer_a"].as_str().unwrap();
    let epoch: [u8; 4] = from_hex(v["epoch_hex"].as_str().unwrap()).try_into().unwrap();
    let gen = v["gen"].as_u64().unwrap();
    let spk: [u8; 32] = URL_SAFE_NO_PAD
        .decode(v["spk_b64url"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let media_epoch_secret: [u8; 32] = from_hex(v["media_epoch_secret_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let commit_a: [u8; 32] = from_hex(v["commit_a_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let commit_b: [u8; 32] = from_hex(v["commit_b_hex"].as_str().unwrap())
        .try_into()
        .unwrap();
    let commit_c: [u8; 32] = from_hex(v["commit_c_hex"].as_str().unwrap())
        .try_into()
        .unwrap();

    let expected_peer_sn: Vec<String> = v["peer_safety_number"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        compute_peer_safety_number(&cfg, room_id, &commit_a, &commit_b).unwrap(),
        expected_peer_sn
    );
    assert_eq!(
        compute_peer_safety_number(&cfg, room_id, &commit_b, &commit_a).unwrap(),
        expected_peer_sn
    );
    let expected_group_sn: Vec<String> = v["group_safety_number"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        compute_group_safety_number(&cfg, room_id, &[commit_c, commit_a, commit_b]).unwrap(),
        expected_group_sn
    );

    assert_eq!(
        to_hex(&encode_sframe_header(3, 5)),
        v["header_small_hex"].as_str().unwrap()
    );
    let large_kid = make_sframe_kid(epoch, 2, 7).unwrap();
    assert_eq!(split_sframe_kid(large_kid), (epoch, 2, 7));
    assert_eq!(
        to_hex(&encode_sframe_header(large_kid, 0x01_00_00_00)),
        v["header_large_hex"].as_str().unwrap()
    );
    let dec = decode_sframe_header(&from_hex(v["header_large_hex"].as_str().unwrap())).unwrap();
    assert_eq!(dec.kid, large_kid);
    assert_eq!(dec.ctr, 0x01_00_00_00);
    // Non-minimal canonical header encodings MUST be rejected.
    assert!(decode_sframe_header(&[0x80, 0x03]).is_none());
    assert!(decode_sframe_header(&[0x90, 0x00, 0x08]).is_none());
    assert!(decode_sframe_header(&[0x08, 0x05]).is_none());
    assert!(decode_sframe_header(&[0x09, 0x00, 0x08]).is_none());

    let epoch_key = derive_media_epoch_key(
        &cfg,
        room_id,
        peer_a,
        epoch,
        gen,
        &spk,
        &commit_a,
        &media_epoch_secret,
    )
    .unwrap();

    let s0 = &v["step0_audio"];
    let d0 = epoch_key.derive_step_key(0, 0).unwrap();
    assert_eq!(format_u64_hex(d0.kid()), s0["kid_hex"].as_str().unwrap());
    assert_eq!(parse_u64_hex(s0["kid_hex"].as_str().unwrap()).unwrap(), d0.kid());
    assert_eq!(to_hex(d0.key()), s0["key_hex"].as_str().unwrap());
    assert_eq!(to_hex(d0.salt()), s0["salt_hex"].as_str().unwrap());
    assert_eq!(
        to_hex(&sframe_nonce(d0.salt(), 0)),
        s0["nonce_0_hex"].as_str().unwrap()
    );
    assert_eq!(
        to_hex(&sframe_nonce(d0.salt(), 42)),
        s0["nonce_42_hex"].as_str().unwrap()
    );

    let mut audio_tx = SFrameSender::new(&epoch_key, 0).unwrap();
    let audio_ct = audio_tx
        .seal(
            &from_hex(s0["plaintext_hex"].as_str().unwrap()),
            &from_hex(s0["metadata_hex"].as_str().unwrap()),
            0,
        )
        .unwrap();
    assert_eq!(to_hex(&audio_ct), s0["protected_hex"].as_str().unwrap());

    let s1 = &v["step1_video"];
    let d1 = epoch_key.derive_step_key(1, 1).unwrap();
    assert_eq!(format_u64_hex(d1.kid()), s1["kid_hex"].as_str().unwrap());
    assert_eq!(to_hex(d1.key()), s1["key_hex"].as_str().unwrap());
    assert_eq!(to_hex(d1.salt()), s1["salt_hex"].as_str().unwrap());

    let mut video_tx = SFrameSender::new(&epoch_key, 1).unwrap();
    let _ = video_tx.ratchet_forward().unwrap();
    let video_ct = video_tx
        .seal(
            &from_hex(s1["plaintext_hex"].as_str().unwrap()),
            &from_hex(s1["metadata_hex"].as_str().unwrap()),
            4,
        )
        .unwrap();
    assert_eq!(to_hex(&video_ct), s1["protected_hex"].as_str().unwrap());

    let mut rx = SFrameReceiver::new(peer_a).unwrap();
    assert!(rx.install_epoch(&epoch_key, 1_000, false).unwrap());
    let opened_audio = rx
        .open(
            1_000,
            &audio_ct,
            &from_hex(s0["metadata_hex"].as_str().unwrap()),
            0,
        )
        .unwrap();
    assert_eq!(opened_audio, from_hex(s0["plaintext_hex"].as_str().unwrap()));
    // Replay MUST fail.
    assert!(rx
        .open(
            1_000,
            &audio_ct,
            &from_hex(s0["metadata_hex"].as_str().unwrap()),
            0,
        )
        .is_none());
    let opened_video = rx
        .open(
            1_000,
            &video_ct,
            &from_hex(s1["metadata_hex"].as_str().unwrap()),
            4,
        )
        .unwrap();
    assert_eq!(opened_video, from_hex(s1["plaintext_hex"].as_str().unwrap()));
    // Tampered unencrypted prefix MUST fail (prefix is in AAD).
    let mut bad_prefix = video_ct.clone();
    bad_prefix[0] ^= 0x01;
    assert!(rx
        .open(
            1_000,
            &bad_prefix,
            &from_hex(s1["metadata_hex"].as_str().unwrap()),
            4,
        )
        .is_none());
}
