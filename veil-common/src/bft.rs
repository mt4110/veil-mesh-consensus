//! Pure `#![no_std]`, zero-heap BFT active-defense state-machine kernel.
//!
//! All functions in this module are deterministic, allocation-free, and
//! suitable for both userspace mesh daemons and formal verification via Kani.

/// Maximum supported number of peers in a mesh cluster.
pub const MAX_MESH_PEERS: usize = 16;

/// Returns the active-defense quorum size for a cluster of `n` peers.
///
/// - For `n == 3`: returns `Some(2)` (2-of-3 active-defense quorum; tolerates
///   1 partitioned/unavailable host while preserving quorum intersection
///   `2 * q > n` and rejecting any single-node unilateral action `1 < q`).
/// - For `4 <= n <= MAX_MESH_PEERS`: returns `Some(n - (n - 1) / 3)` (standard
///   `n - f` where `f = (n - 1) / 3`: `4 -> 3`, `5 -> 4`, `6 -> 5`, `7 -> 5`).
/// - Returns `None` for `n < 3` or `n > MAX_MESH_PEERS`.
#[inline]
pub const fn active_defense_quorum_size(n: usize) -> Option<usize> {
    if n < 3 || n > MAX_MESH_PEERS {
        None
    } else if n == 3 {
        Some(2)
    } else {
        Some(n - (n - 1) / 3)
    }
}

/// Returns the strict BFT quorum size `floor(2n / 3) + 1` for `4 <= n <= MAX_MESH_PEERS`.
///
/// Satisfies `3 * q > 2 * n` and `q <= n` (`4 -> 3`, `5 -> 4`, `6 -> 5`, `7 -> 5`).
/// Returns `None` for `n < 4` or `n > MAX_MESH_PEERS`.
#[inline]
pub const fn strict_bft_quorum_size(n: usize) -> Option<usize> {
    if n < 4 || n > MAX_MESH_PEERS {
        None
    } else {
        Some((2 * n) / 3 + 1)
    }
}

/// Checks strict monotonic epoch progression, rejecting epoch `0` and any rollback or replay.
#[inline]
pub const fn check_monotonic_epoch(last_epoch: u64, candidate_epoch: u64) -> bool {
    candidate_epoch > 0 && candidate_epoch > last_epoch
}

/// Outcome of checking a voter's candidate target hash against any previously recorded vote
/// for the same `(epoch, seq, voter_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteCheck {
    /// First vote seen for this `(epoch, seq, voter_id)`.
    Accepted,
    /// Identical vote already recorded; idempotent.
    DuplicateIdempotent,
    /// Conflicting target hash signed by the same voter at the same `(epoch, seq)`.
    Equivocation,
}

#[inline]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 16 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Classifies an incoming vote against an optional previously recorded target hash
/// using constant-time bytewise comparison.
#[inline]
pub fn check_vote_equivocation(
    existing_target_hash: Option<[u8; 32]>,
    new_target_hash: [u8; 32],
) -> VoteCheck {
    match existing_target_hash {
        None => VoteCheck::Accepted,
        Some(prev) => {
            if ct_eq_32(&prev, &new_target_hash) {
                VoteCheck::DuplicateIdempotent
            } else {
                VoteCheck::Equivocation
            }
        }
    }
}

/// Checks that a 16-byte nonce is non-zero and has not been seen before.
#[inline]
pub fn check_nonce_fresh(seen: &[[u8; 16]], nonce: [u8; 16]) -> bool {
    let mut non_zero = 0u8;
    let mut i = 0usize;
    while i < 16 {
        non_zero |= nonce[i];
        i += 1;
    }
    if non_zero == 0 {
        return false;
    }

    let mut idx = 0usize;
    while idx < seen.len() {
        if ct_eq_16(&seen[idx], &nonce) {
            return false;
        }
        idx += 1;
    }
    true
}

/// Verifies contiguous sequence numbering (overflow-safe) and hash-chain linkage
/// between the previous WORM WAL tip and the next record.
#[inline]
pub fn verify_wal_link(
    prev_tip: [u8; 32],
    record_prev: [u8; 32],
    prev_seq: u64,
    record_seq: u64,
) -> bool {
    match prev_seq.checked_add(1) {
        Some(expected_seq) if expected_seq == record_seq => ct_eq_32(&prev_tip, &record_prev),
        _ => false,
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::{
        evaluate_lsm_policy, evaluate_peer_policy_at, NodeLsmPolicy, PeerPolicy, XdpVerdict,
    };

    #[kani::proof]
    fn kani_active_defense_quorum_bounds_and_intersection() {
        let n: usize = kani::any();
        kani::assume(n <= 20);
        match active_defense_quorum_size(n) {
            None => {
                assert!(n < 3 || n > MAX_MESH_PEERS);
            }
            Some(q) => {
                assert!(n >= 3 && n <= MAX_MESH_PEERS);
                assert!(2 * q > n);
                assert!(q <= n);
                assert!(1 < q);
            }
        }
    }

    #[kani::proof]
    fn kani_strict_bft_quorum_exceeds_two_thirds() {
        let n: usize = kani::any();
        kani::assume(n <= 20);
        match strict_bft_quorum_size(n) {
            None => {
                assert!(n < 4 || n > MAX_MESH_PEERS);
            }
            Some(q) => {
                assert!(n >= 4 && n <= MAX_MESH_PEERS);
                assert!(3 * q > 2 * n);
                assert!(q <= n);
            }
        }
    }

    #[kani::proof]
    fn kani_monotonic_epoch_rejects_zero_and_rollback() {
        let last: u64 = kani::any();
        let cand: u64 = kani::any();
        let ok = check_monotonic_epoch(last, cand);
        if ok {
            assert!(cand >= 1);
            assert!(cand > last);
        }
        if cand == 0 || cand <= last {
            assert!(!ok);
        }
    }

    #[kani::proof]
    fn kani_vote_equivocation_soundness() {
        let base: u8 = kani::any();
        let tag_a: u8 = kani::any();
        let tag_b: u8 = kani::any();
        let pos: usize = kani::any();
        kani::assume(pos < 32);

        let mut a = [base; 32];
        let mut b = [base; 32];
        a[pos] = tag_a;
        b[pos] = tag_b;

        assert!(check_vote_equivocation(None, a) == VoteCheck::Accepted);

        let res = check_vote_equivocation(Some(a), b);
        if tag_a == tag_b {
            assert!(res == VoteCheck::DuplicateIdempotent);
        } else {
            assert!(res == VoteCheck::Equivocation);
        }
    }

    #[kani::proof]
    fn kani_nonce_fresh_rejects_zero_and_replay() {
        let seen: [[u8; 16]; 3] = [
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            [3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3],
        ];

        assert!(!check_nonce_fresh(&seen, [0u8; 16]));

        let idx: usize = kani::any();
        kani::assume(idx < 3);
        assert!(!check_nonce_fresh(&seen, seen[idx]));

        let b0: u8 = kani::any();
        kani::assume(b0 >= 4);
        let mut fresh = [0u8; 16];
        fresh[0] = b0;
        assert!(check_nonce_fresh(&seen, fresh));
    }

    #[kani::proof]
    fn kani_wal_link_enforces_contiguous_seq_and_hash_chain() {
        let prev_seq: u64 = kani::any();
        let rec_seq: u64 = kani::any();
        let base: u8 = kani::any();
        let h_a: u8 = kani::any();
        let h_b: u8 = kani::any();
        let pos: usize = kani::any();
        kani::assume(pos < 32);

        let mut prev_tip = [base; 32];
        let mut rec_prev = [base; 32];
        prev_tip[pos] = h_a;
        rec_prev[pos] = h_b;

        let ok = verify_wal_link(prev_tip, rec_prev, prev_seq, rec_seq);

        if prev_seq == u64::MAX {
            assert!(!ok);
        } else if rec_seq != prev_seq + 1 {
            assert!(!ok);
        } else if h_a != h_b {
            assert!(!ok);
        } else {
            assert!(ok);
        }
    }

    #[kani::proof]
    fn kani_peer_policy_expiry_and_drop() {
        let trusted: u8 = kani::any();
        let expires: u64 = kani::any();
        let now: u64 = kani::any();
        let policy = PeerPolicy {
            trusted,
            _pad: [0; 3],
            epoch: 1,
            expires_at_boot_ns: expires,
        };

        let verdict = evaluate_peer_policy_at(Some(&policy), now);
        if expires != 0 && now >= expires {
            assert!(verdict == XdpVerdict::Pass);
        } else if trusted == 0 {
            assert!(verdict == XdpVerdict::Drop);
        } else {
            assert!(verdict == XdpVerdict::Pass);
        }
    }

    #[kani::proof]
    fn kani_lsm_lockdown_fail_closed() {
        let lockdown: u8 = kani::any();
        let policy = NodeLsmPolicy {
            lockdown,
            _pad: [0; 3],
            epoch: 1,
        };

        let decision = evaluate_lsm_policy(Some(&policy));
        if lockdown != 0 {
            assert!(decision == -1);
        } else {
            assert!(decision == 0);
        }
        assert!(evaluate_lsm_policy(None) == 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_defense_quorum_values_and_invariants() {
        assert_eq!(active_defense_quorum_size(0), None);
        assert_eq!(active_defense_quorum_size(1), None);
        assert_eq!(active_defense_quorum_size(2), None);
        assert_eq!(active_defense_quorum_size(3), Some(2));
        assert_eq!(active_defense_quorum_size(4), Some(3));
        assert_eq!(active_defense_quorum_size(5), Some(4));
        assert_eq!(active_defense_quorum_size(6), Some(5));
        assert_eq!(active_defense_quorum_size(7), Some(5));
        assert_eq!(active_defense_quorum_size(16), Some(11));
        assert_eq!(active_defense_quorum_size(17), None);

        for n in 3..=MAX_MESH_PEERS {
            let q = active_defense_quorum_size(n).unwrap();
            assert!(2 * q > n, "quorum intersection violated for n={n}, q={q}");
            assert!(q <= n);
            assert!(q > 1);
        }
    }

    #[test]
    fn strict_bft_quorum_values_and_invariants() {
        assert_eq!(strict_bft_quorum_size(3), None);
        assert_eq!(strict_bft_quorum_size(4), Some(3));
        assert_eq!(strict_bft_quorum_size(5), Some(4));
        assert_eq!(strict_bft_quorum_size(6), Some(5));
        assert_eq!(strict_bft_quorum_size(7), Some(5));
        assert_eq!(strict_bft_quorum_size(16), Some(11));
        assert_eq!(strict_bft_quorum_size(17), None);

        for n in 4..=MAX_MESH_PEERS {
            let q = strict_bft_quorum_size(n).unwrap();
            assert!(3 * q > 2 * n, "strict BFT bound violated for n={n}, q={q}");
            assert!(q <= n);
        }
    }

    #[test]
    fn monotonic_epoch_checks() {
        assert!(!check_monotonic_epoch(0, 0));
        assert!(check_monotonic_epoch(0, 1));
        assert!(!check_monotonic_epoch(5, 5));
        assert!(!check_monotonic_epoch(5, 4));
        assert!(check_monotonic_epoch(5, 6));
        assert!(!check_monotonic_epoch(u64::MAX, u64::MAX));
    }

    #[test]
    fn vote_equivocation_checks() {
        let h1 = [0x11u8; 32];
        let h2 = [0x22u8; 32];
        assert_eq!(check_vote_equivocation(None, h1), VoteCheck::Accepted);
        assert_eq!(
            check_vote_equivocation(Some(h1), h1),
            VoteCheck::DuplicateIdempotent
        );
        assert_eq!(
            check_vote_equivocation(Some(h1), h2),
            VoteCheck::Equivocation
        );
    }

    #[test]
    fn nonce_freshness_checks() {
        let n1 = [1u8; 16];
        let n2 = [2u8; 16];
        let seen = [n1];
        assert!(!check_nonce_fresh(&seen, [0u8; 16]));
        assert!(!check_nonce_fresh(&seen, n1));
        assert!(check_nonce_fresh(&seen, n2));
    }

    #[test]
    fn wal_link_checks() {
        let tip = [0xAAu8; 32];
        let wrong = [0xBBu8; 32];
        assert!(verify_wal_link(tip, tip, 0, 1));
        assert!(!verify_wal_link(tip, wrong, 0, 1));
        assert!(!verify_wal_link(tip, tip, 1, 1));
        assert!(!verify_wal_link(tip, tip, 1, 3));
        assert!(!verify_wal_link(tip, tip, u64::MAX, 0));
    }
}
