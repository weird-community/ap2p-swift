use crate::derivations::peer_id_bytes;

/// Scrubs an ICE candidate attribute string (with or without leading `a=candidate:` / `candidate:`).
///
/// When `allow_direct` is `false`:
/// - Drops any candidate whose `typ` is not `relay` (`host`, `srflx`, `prflx`, or malformed).
/// - Rewrites `raddr <ip>` to `raddr 0.0.0.0` (IPv4) or `raddr ::` (IPv6).
/// - Rewrites `rport <port>` to `rport 0`.
/// - Strips `network-id` and `network-cost` extensions.
pub fn scrub_ice_candidate(candidate: &str, allow_direct: bool) -> Option<String> {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return None;
    }
    if allow_direct {
        return Some(trimmed.to_string());
    }

    let (prefix, body) = if let Some(rest) = trimmed.strip_prefix("a=candidate:") {
        ("a=candidate:", rest)
    } else if let Some(rest) = trimmed.strip_prefix("candidate:") {
        ("candidate:", rest)
    } else {
        ("", trimmed)
    };

    let tokens: Vec<&str> = body.split_whitespace().collect();
    // RFC 8445 positional fields: foundation component transport priority ip port typ relay
    if tokens.len() < 8 {
        return None;
    }
    if !matches!(tokens[1], "1" | "2") {
        return None;
    }
    if !tokens[2].eq_ignore_ascii_case("udp") && !tokens[2].eq_ignore_ascii_case("tcp") {
        return None;
    }
    if tokens[3].parse::<u32>().is_err() || tokens[5].parse::<u16>().is_err() {
        return None;
    }
    if !tokens[6].eq_ignore_ascii_case("typ") || !tokens[7].eq_ignore_ascii_case("relay") {
        return None;
    }

    let is_ipv6 = tokens[4].contains(':');
    let zero_ip = if is_ipv6 { "::" } else { "0.0.0.0" };

    // Rebuild strictly from an allowlist of extensions (case-insensitive).
    let mut out = Vec::with_capacity(tokens.len());
    out.extend_from_slice(&tokens[..8]);
    let mut i = 8;
    while i < tokens.len() {
        let key = tokens[i];
        if key.eq_ignore_ascii_case("raddr") {
            let _val = tokens.get(i + 1)?;
            out.push("raddr");
            out.push(zero_ip);
            i += 2;
        } else if key.eq_ignore_ascii_case("rport") {
            let _val = tokens.get(i + 1)?;
            out.push("rport");
            out.push("0");
            i += 2;
        } else if key.eq_ignore_ascii_case("generation") {
            if let Some(&val) = tokens.get(i + 1) {
                if val.bytes().all(|b| b.is_ascii_digit()) {
                    out.push("generation");
                    out.push(val);
                }
            }
            i += 2;
        } else if key.eq_ignore_ascii_case("tcptype") {
            if let Some(&val) = tokens.get(i + 1) {
                if matches!(
                    val.to_ascii_lowercase().as_str(),
                    "active" | "passive" | "so"
                ) {
                    out.push("tcptype");
                    out.push(val);
                }
            }
            i += 2;
        } else if key.eq_ignore_ascii_case("ufrag") {
            if let Some(&val) = tokens.get(i + 1) {
                if val
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
                {
                    out.push("ufrag");
                    out.push(val);
                }
            }
            i += 2;
        } else {
            // Drop any unknown extension key/value pair (e.g. network-id, network-cost).
            i += if i + 1 < tokens.len() { 2 } else { 1 };
        }
    }

    Some(format!("{prefix}{}", out.join(" ")))
}

/// Validates DTLS SDP invariants (`a=fingerprint:sha-256` and `a=setup:`) on both inbound
/// and outbound SDPs, and when `!allow_direct`, strips non-relay embedded candidates, zeros
/// `raddr`/`rport`, strips `network-id`/`network-cost`, and normalizes `c=` and `o=` IPs.
pub fn sanitize_and_validate_sdp(sdp: &str, allow_direct: bool) -> Option<String> {
    if sdp.trim().is_empty() {
        return None;
    }
    let line_ending = if sdp.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing_newline = sdp.ends_with('\n');

    let mut has_sha256_fp = false;
    let mut has_setup = false;
    let mut out_lines: Vec<String> = Vec::new();

    for raw_line in sdp.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }

        if let Some(fp) = line.strip_prefix("a=fingerprint:") {
            let mut parts = fp.split_whitespace();
            let alg = parts.next()?.to_ascii_lowercase();
            let digest = parts.next()?;
            if alg != "sha-256" || !is_valid_sha256_fingerprint(digest) {
                return None;
            }
            has_sha256_fp = true;
            out_lines.push(line.to_string());
            continue;
        }

        if let Some(role) = line.strip_prefix("a=setup:") {
            if matches!(role.trim(), "actpass" | "active" | "passive" | "holdconn") {
                has_setup = true;
                out_lines.push(line.to_string());
                continue;
            }
            return None;
        }

        if !allow_direct {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("a=candidate:") {
                if let Some(scrubbed) = scrub_ice_candidate(line, false) {
                    out_lines.push(scrubbed);
                }
                continue;
            }
            if lower.starts_with("a=remote-candidates:") {
                continue;
            }
            if lower.starts_with("a=rtcp:") && (lower.contains("ip4") || lower.contains("ip6")) {
                continue;
            }
            if lower.starts_with("c=") {
                let toks: Vec<&str> = line[2..].split_whitespace().collect();
                if toks.len() >= 3 && toks[0].eq_ignore_ascii_case("IN") {
                    if toks[1].eq_ignore_ascii_case("IP4") {
                        out_lines.push("c=IN IP4 0.0.0.0".to_string());
                        continue;
                    }
                    if toks[1].eq_ignore_ascii_case("IP6") {
                        out_lines.push("c=IN IP6 ::".to_string());
                        continue;
                    }
                }
                return None;
            }
            if let Some(orig) = line.strip_prefix("o=") {
                let mut toks: Vec<&str> = orig.split_whitespace().collect();
                if toks.len() >= 6 && toks[3].eq_ignore_ascii_case("IN") {
                    if toks[4].eq_ignore_ascii_case("IP4") {
                        toks[5] = "0.0.0.0";
                    } else if toks[4].eq_ignore_ascii_case("IP6") {
                        toks[5] = "::";
                    }
                    out_lines.push(format!("o={}", toks.join(" ")));
                    continue;
                }
            }
        }

        out_lines.push(line.to_string());
    }

    if !has_sha256_fp || !has_setup {
        return None;
    }

    let mut result = out_lines.join(line_ending);
    if trailing_newline {
        result.push_str(line_ending);
    }
    Some(result)
}

fn is_valid_sha256_fingerprint(s: &str) -> bool {
    let groups: Vec<&str> = s.split(':').collect();
    groups.len() == 32
        && groups
            .iter()
            .all(|g| g.len() == 2 && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Byte-wise XOR distance between two 16-byte peer IDs.
pub fn xor_distance(a: &str, b: &str) -> Option<[u8; 16]> {
    let ab = peer_id_bytes(a).ok()?;
    let bb = peer_id_bytes(b).ok()?;
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = ab[i] ^ bb[i];
    }
    Some(out)
}

/// Returns the `n` nearest verified peers to `own`, excluding `own`.
pub fn nearest_peers<'a>(own: &str, members: &'a [String], n: usize) -> Vec<&'a str> {
    let mut ranked: Vec<([u8; 16], &str)> = members
        .iter()
        .filter(|m| m.as_str() != own)
        .filter_map(|m| xor_distance(own, m).map(|d| (d, m.as_str())))
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    ranked.into_iter().take(n).map(|(_, id)| id).collect()
}

/// Symmetric XOR-distance mesh rule: `a` and `b` negotiate direct WebRTC iff
/// `b ∈ near(a)` and `a ∈ near(b)`. When `max_direct_peers` is `None`, returns `true`.
pub fn allows_direct_in_mesh(
    a: &str,
    b: &str,
    verified_members: &[String],
    max_direct_peers: Option<usize>,
) -> bool {
    let Some(n) = max_direct_peers else {
        return true;
    };
    if n == 0 || a == b {
        return false;
    }
    let mut all: Vec<String> = verified_members.to_vec();
    if !all.iter().any(|m| m == a) {
        all.push(a.to_string());
    }
    if !all.iter().any(|m| m == b) {
        all.push(b.to_string());
    }
    let near_a = nearest_peers(a, &all, n);
    let near_b = nearest_peers(b, &all, n);
    near_a.contains(&b) && near_b.contains(&a)
}
