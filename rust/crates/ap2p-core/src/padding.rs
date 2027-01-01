use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

const SMALL_BUCKETS: [usize; 5] = [256, 512, 1024, 2048, 4096];
const MID_STEP: usize = 4096;
const MID_LIMIT: usize = 65_536;
const LARGE_STEP: usize = 32_768;

/// Computes the padded bucket length for a plaintext of `len` bytes.
///
/// Always appends at least the `0x80` delimiter, so the returned length is strictly
/// greater than `len`.
pub fn padded_length(len: usize) -> Option<usize> {
    let need = len.checked_add(1)?;
    if need <= 4096 {
        return SMALL_BUCKETS.iter().copied().find(|&b| need <= b);
    }
    if need <= MID_LIMIT {
        return need
            .checked_add(MID_STEP - 1)
            .map(|x| (x / MID_STEP) * MID_STEP);
    }
    need.checked_add(LARGE_STEP - 1)
        .map(|x| (x / LARGE_STEP) * LARGE_STEP)
}

/// Checks whether `len` is a valid E2E v1 bucket length.
pub fn is_valid_bucket_length(len: usize) -> bool {
    if len == 0 {
        return false;
    }
    if len <= 4096 {
        return SMALL_BUCKETS.contains(&len);
    }
    if len <= MID_LIMIT {
        return len.is_multiple_of(MID_STEP);
    }
    len.is_multiple_of(LARGE_STEP)
}

/// Pads `data` as `data || 0x80 || 0x00*` to its bucket size.
pub fn pad(data: &[u8]) -> Vec<u8> {
    let target = padded_length(data.len()).expect("padding length overflow");
    let mut out = vec![0u8; target];
    out[..data.len()].copy_from_slice(data);
    out[data.len()] = 0x80;
    out
}

/// Validates bucket length and removes `0x80 || 0x00*` padding using a full-buffer
/// constant-time-friendly reverse scan. Returns `None` on any invalid padding.
pub fn unpad(buf: &[u8]) -> Option<Vec<u8>> {
    if !is_valid_bucket_length(buf.len()) {
        return None;
    }
    let mut found = Choice::from(0u8);
    let mut valid_marker = Choice::from(0u8);
    let mut marker_idx: u64 = 0;

    for (i, &byte) in buf.iter().enumerate().rev() {
        let non_zero = !byte.ct_eq(&0u8);
        let first_non_zero = non_zero & !found;
        let is_delim = byte.ct_eq(&0x80u8);
        valid_marker = Choice::conditional_select(&valid_marker, &is_delim, first_non_zero);
        let idx = i as u64;
        marker_idx = u64::conditional_select(&marker_idx, &idx, first_non_zero);
        found |= non_zero;
    }

    if bool::from(found & valid_marker) {
        Some(buf[..marker_idx as usize].to_vec())
    } else {
        None
    }
}
