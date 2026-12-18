//! The PQ side-band round state a stored session can be in the middle of: the A.4 ratchet,
//! the A.3 bootstrap of the deferred send-group PQ half, and the A.5 PQ-only re-key. See
//! the book's Protocol Flows chapter, A.3-A.5.

use super::*;

/// PQ side-band round state carried between the messages of one exchange. At most one round
/// is in flight, which is the mutual exclusion between A.3, A.4 and A.5.
pub(in crate::session) enum PqInflight {
    /// Initiator holds the ephemeral (decapsulation key) until it receives the ciphertext.
    Initiating(apq::pq_ratchet::PqEphemeral),
    /// A.3 initiator awaiting the responder's `Welcome'`. Carries nothing: the welcome is
    /// self-sufficient, and the secret this round injects is exported from the group it
    /// carries rather than held across the round.
    BootstrapInitiated,
    /// A.3 responder awaiting the initiator's bind — the frame that proves it joined.
    BootstrapResponded,
    /// Responder holds the shared secret until it receives the stapled bind. `Zeroizing` wipes the
    /// secret from memory on drop, whether it is consumed by the bind or abandoned.
    ///
    /// `wire_ct` is the round's `[enc][sealed S]` payload. It is `None` for a round restored
    /// from a v2 archive: those legs rode the PQ group, and the payload cannot be recovered
    /// from `s` (it is MLS-encrypted to the peer).
    Responding {
        secret: Zeroizing<Vec<u8>>,
        wire_ct: Option<Vec<u8>>,
    },
    /// A.5 initiator awaiting the responder's Commit'. Carries nothing: the round's
    /// credential handoff already rode the leg-1 Upd' (the proposal replaces the
    /// proposer's leaf), and the leg-3 ack is a pathless partial commit that touches
    /// no leaf.
    RekeyInitiated,
    /// A.5 responder awaiting the initiator's ack — a stapled bind, as in A.3 and A.4.
    RekeyResponded,
}

/// Which PQ round wedged past its point of no return (`SessionInner::past_no_return`).
///
/// The recovery is the same for all three — re-establish — but the diagnosis is not, and
/// the archived tag is the only forensic record of which one-shot went: the state a torn
/// trigger leaves behind reads as healthy from every other angle (A.3's even flips
/// `is_fully_established()` to true). Wire tags are explicit and additive, as
/// `WirePqInflight`'s `kind` is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::session) enum PqWedge {
    /// A.3 — the peer's PQ group was JOINED and the pre-committed key package spent.
    Bootstrap = 0,
    /// A.4 — the sealed secret was opened and the ephemeral discarded.
    Ratchet = 1,
    /// A.5 — the responder's Commit' applied and our Upd' spent.
    Rekey = 2,
}
