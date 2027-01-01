/// Default maximum nesting depth for any untrusted JSON wire payload.
pub const DEFAULT_MAX_JSON_DEPTH: usize = 32;

/// Single-pass, non-recursive JSON nesting depth guard.
///
/// Respects string literals and backslash escapes so braces/brackets inside strings
/// do not affect depth. Returns `false` if nesting ever exceeds `max_depth` or if
/// an unescaped string literal fails to terminate cleanly.
pub fn check_json_depth(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = match depth.checked_add(1) {
                    Some(d) if d <= max_depth => d,
                    _ => return false,
                };
            }
            b'}' | b']' => {
                depth = match depth.checked_sub(1) {
                    Some(d) => d,
                    None => return false,
                };
            }
            _ => {}
        }
    }

    !in_string && depth == 0
}
