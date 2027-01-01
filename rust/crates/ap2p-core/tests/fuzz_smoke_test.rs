use ap2p_core::chunking::{ChunkEncoding, ChunkMessage, ChunkReassembler};
use ap2p_core::config::NamespaceConfig;
use ap2p_core::envelope::{open_mailbox_blob, JsonEnvelope};
use ap2p_core::ip_privacy::{sanitize_and_validate_sdp, scrub_ice_candidate};
use ap2p_core::json_guard::check_json_depth;
use ap2p_core::padding::unpad;
use ap2p_core::sender_key::{unwrap_skey, EphemeralRoomKem, SkeyMessage};
use ap2p_core::session::{PrivateBundle, Session};

struct FuzzRng(u64);
impl FuzzRng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = (self.next_u64() as usize) % (max_len + 1);
        let mut out = vec![0u8; len];
        for b in &mut out {
            *b = (self.next_u64() & 0xff) as u8;
        }
        out
    }
}

#[test]
fn deterministic_fuzz_smoke_zero_panics() {
    let mut rng = FuzzRng(0xfeed_face_cafe_babe);
    let cfg = NamespaceConfig::new("fuzz/v1").unwrap();
    let kem = EphemeralRoomKem::from_seed([0x11; 32]);
    let priv_b = PrivateBundle::from_seeds([0x22; 32], [0x33; 32], [0x44; 64]);
    let mut re = ChunkReassembler::new(8, 1024 * 1024, 60_000);
    let room_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let from = "00000000000000000000000000000001";
    let to = "00000000000000000000000000000002";

    for i in 0..10_000u64 {
        let buf = rng.next_bytes(320);
        let _ = unpad(&buf);
        let _ = check_json_depth(&buf, 32);
        let _ = open_mailbox_blob(&cfg, room_id, &[0x55; 32], &buf, 32);
        let _ = Session::accept(&cfg, &priv_b, None, &buf, "ctx");

        if let Ok(s) = std::str::from_utf8(&buf) {
            let _ = JsonEnvelope::from_json_str(s);
            let _ = scrub_ice_candidate(s, false);
            let _ = sanitize_and_validate_sdp(s, false);
            if let Ok(msg) = serde_json::from_str::<SkeyMessage>(s) {
                let _ = unwrap_skey(&cfg, room_id, from, to, &kem, &msg);
            }
        }
        if i % 10 == 0 {
            let _ = re.push(
                i,
                &ChunkMessage {
                    kind: "chunk".to_string(),
                    id: "AAAAAAAAAAA".to_string(),
                    i: (i % 5) as u32,
                    n: 3,
                    enc: ChunkEncoding::Bin,
                    d: "AAAA".to_string(),
                },
            );
        }
    }
}
