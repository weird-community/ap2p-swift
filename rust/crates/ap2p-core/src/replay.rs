use std::collections::VecDeque;

use crate::error::CoreError;

const MAX_RETIRED_EPOCHS: usize = 128;

/// Monotonic `epoch(4) || counter(u64be)` nonce generator paired with a 128-bit connection nonce.
pub struct Sealer {
    conn_nonce: [u8; 16],
    epoch: [u8; 4],
    counter: u64,
}

impl Sealer {
    pub fn new(epoch: [u8; 4]) -> Self {
        Self {
            conn_nonce: [0u8; 16],
            epoch,
            counter: 0,
        }
    }

    pub fn with_conn_nonce(conn_nonce: [u8; 16], epoch: [u8; 4]) -> Self {
        Self {
            conn_nonce,
            epoch,
            counter: 0,
        }
    }

    pub fn from_rng(rng: &mut dyn crate::pq::EntropySource) -> Self {
        let mut conn_nonce = [0u8; 16];
        let mut epoch = [0u8; 4];
        rng.fill_bytes(&mut conn_nonce);
        rng.fill_bytes(&mut epoch);
        Self::with_conn_nonce(conn_nonce, epoch)
    }

    pub fn conn_nonce(&self) -> &[u8; 16] {
        &self.conn_nonce
    }

    pub fn epoch(&self) -> [u8; 4] {
        self.epoch
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    /// Returns the next unique 12-byte IV, failing closed on counter exhaustion.
    pub fn next_iv(&mut self) -> Result<[u8; 12], CoreError> {
        if self.counter >= u64::MAX - 1 {
            return Err(CoreError::CounterOverflow);
        }
        let mut iv = [0u8; 12];
        iv[..4].copy_from_slice(&self.epoch);
        iv[4..].copy_from_slice(&self.counter.to_be_bytes());
        self.counter += 1;
        Ok(iv)
    }
}

/// 64-counter sliding replay window with retired-epoch rejection.
///
/// Always call `check` before AEAD verification and `commit` **only** after
/// authentication succeeds so tampered packets never advance replay state.
#[derive(Clone, Debug, Default)]
pub struct ReplayWindow {
    current_session: Option<([u8; 16], [u8; 4])>,
    highest: u64,
    bitmap: u64,
    retired_sessions: VecDeque<([u8; 16], [u8; 4])>,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.current_session.is_none() && self.retired_sessions.is_empty()
    }

    /// Pure read-only check whether `(conn_nonce, epoch, counter)` is eligible for acceptance.
    pub fn check_conn(&self, conn_nonce: [u8; 16], epoch: [u8; 4], counter: u64) -> bool {
        let key = (conn_nonce, epoch);
        if self.retired_sessions.contains(&key) {
            return false;
        }
        match self.current_session {
            None => true,
            Some(cur) if cur != key => true,
            Some(_) => {
                if counter > self.highest {
                    true
                } else {
                    let delta = self.highest - counter;
                    if delta >= 64 {
                        false
                    } else {
                        (self.bitmap & (1u64 << delta)) == 0
                    }
                }
            }
        }
    }

    /// Records `(conn_nonce, epoch, counter)` as seen. Call **only** after AEAD verification passes.
    pub fn commit_conn(&mut self, conn_nonce: [u8; 16], epoch: [u8; 4], counter: u64) {
        let key = (conn_nonce, epoch);
        match self.current_session {
            None => {
                self.current_session = Some(key);
                self.highest = counter;
                self.bitmap = 1;
            }
            Some(cur) if cur != key => {
                if self.retired_sessions.len() >= MAX_RETIRED_EPOCHS {
                    self.retired_sessions.pop_front();
                }
                self.retired_sessions.push_back(cur);
                self.current_session = Some(key);
                self.highest = counter;
                self.bitmap = 1;
            }
            Some(_) => {
                if counter > self.highest {
                    let shift = counter - self.highest;
                    if shift >= 64 {
                        self.bitmap = 1;
                    } else {
                        self.bitmap = (self.bitmap << shift) | 1;
                    }
                    self.highest = counter;
                } else {
                    let delta = self.highest - counter;
                    if delta < 64 {
                        self.bitmap |= 1u64 << delta;
                    }
                }
            }
        }
    }

    /// Pure read-only check whether `(epoch, counter)` is eligible for acceptance.
    pub fn check(&self, epoch: [u8; 4], counter: u64) -> bool {
        self.check_conn([0u8; 16], epoch, counter)
    }

    /// Records `(epoch, counter)` as seen. Call **only** after AEAD verification passes.
    pub fn commit(&mut self, epoch: [u8; 4], counter: u64) {
        self.commit_conn([0u8; 16], epoch, counter);
    }
}

pub fn split_iv(iv: &[u8; 12]) -> ([u8; 4], u64) {
    let mut epoch = [0u8; 4];
    epoch.copy_from_slice(&iv[..4]);
    let mut ctr = [0u8; 8];
    ctr.copy_from_slice(&iv[4..]);
    (epoch, u64::from_be_bytes(ctr))
}

pub fn join_iv(epoch: [u8; 4], counter: u64) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[..4].copy_from_slice(&epoch);
    iv[4..].copy_from_slice(&counter.to_be_bytes());
    iv
}
