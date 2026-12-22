//! The APQ Combiner crate: the `{classical, pq}` group pair as far as a stored session
//! needs it — rebuilding a [`CombinerGroup`] from its stored halves and reading the
//! sender of a commit. The session layer (`two-mls-pq`) drives it through
//! [`CombinerClient`] and [`load_combiner_group`].
//!
//! The crate is UniFFI-free and crypto-provider agnostic: no concrete provider is
//! compiled in. The consumer injects a classical and a PQ `CryptoProvider` (see
//! [`CryptoConfig`]), and a provider that cannot supply a required cipher suite fails at
//! client construction with [`CombinerError::UnsupportedCipherSuite`].

pub mod authentication;
mod client;
mod component;
mod group;
pub mod pq_ratchet;
mod rules;
mod storage;

pub use client::{ApqCipherSuite, ArchivedIdentity, CombinerClient, CryptoConfig};

pub use group::{
    load_combiner_group, sender_client_id, CombinerGroup, CombinerGroupState, ExportedPsk,
    PqMlsGroup, APQ_PRIVATE_MESSAGE_TAG, APQ_TAG,
};

/// Failure categories for the combiner layer. The two-mls layer maps these onto its
/// UniFFI error enum (`TwoMlsPqError`) one-to-one.
#[derive(Debug, thiserror::Error)]
pub enum CombinerError {
    #[error("MLS group error")]
    Mls,
    #[error("invalid key package")]
    InvalidKeyPackage,
    #[error("missing welcome")]
    MissingWelcome,
    #[error("decryption failed")]
    DecryptionFailed,
    /// A persistence blob (session archive or group-state snapshot) is structurally invalid:
    /// wrong version, truncation, trailing bytes, or a violated storage invariant. Distinct
    /// from [`DecryptionFailed`](Self::DecryptionFailed), which is an authentication failure
    /// of a sealed blob (wrong key or tampered ciphertext).
    #[error("invalid archive")]
    ArchiveInvalid,
    /// An injected crypto provider cannot supply a required cipher suite — e.g. a PQ
    /// provider built without ML-KEM support. Surfaces at client construction, not deep
    /// in a session.
    #[error("crypto provider does not support the required cipher suite")]
    UnsupportedCipherSuite,
    /// An observed cipher-suite pair does not match the session's expected [`ApqCipherSuite`],
    /// or is not a coherent APQ combination (unrecognized suite, or a classical suite in the PQ
    /// slot). Distinct from [`UnsupportedCipherSuite`](Self::UnsupportedCipherSuite),
    /// which is a local provider-capability gap.
    #[error("cipher suite mismatch")]
    CipherSuiteMismatch,
    /// The draft -02 bookkeeping failed verification: an `APQInfo` GroupContext extension is
    /// missing or inconsistent across a pair's halves, an `AppDataUpdate` epoch attestation
    /// does not match the actual post-commit epochs, or the two halves' rosters diverge.
    #[error("APQInfo missing or inconsistent")]
    ApqInfoMismatch,
    /// The `AppBinding` GroupContext extension failed verification against the caller's
    /// expectation: expected but absent or unequal (a welcome for the wrong relationship —
    /// or a downgrade attempt, exactly like a missing `APQInfo`), present but unexpected
    /// (never silently accepted — the caller must state the binding it can verify),
    /// present on a PQ half (the binding lives on the classical halves only), present
    /// but undecodable, or an empty binding supplied at creation (reserved as invalid —
    /// `None` is the unbound state).
    #[error("AppBinding missing, unexpected, or inconsistent")]
    AppBindingMismatch,
}

pub type Result<T> = std::result::Result<T, CombinerError>;
