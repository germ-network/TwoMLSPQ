//! A self-contained combiner invitation, its opaque archive encoding, and the
//! generate/restore orchestration over the generic `apq` combiner. An invitation is the
//! signing identity (ClientId + per-half signing keys) paired with one combiner key
//! package's private material — everything needed to receive a welcome and HPKE-decrypt,
//! with no live client. It is the Rust analogue of the classical `MLSInvitationClientV2`.

use std::collections::{BTreeMap, BTreeSet};

use mls_rs::mls_rs_codec::MlsDecode;

use crate::{Result, TwoMlsPqError};

// The version byte covers the WHOLE archive layout, not just the invitation blob it sits in.
// Still pre-release, so a layout change need not bump it — there are no persisted invitations
// to reject; a mismatch just fails to decode (`ArchiveInvalid`) and is regenerated. The header
// also carries the concrete `ApqCipherSuite` pair (4 bytes, classical then pq, big-endian),
// matching the session archive; a pair differing from this build's pinned suite
// (`providers::APQ_SUITE`) is rejected — the suite is an explicit, checked property.
//
// PRE-RELEASE FLOOR RESET (2026-07-13, alongside SESSION_ARCHIVE_VERSION): the v1–v4
// ladder carried no compatibility value (every bump was a hard cut; the history stays in
// git — most recently v4, the AppBinding capability cut, whose rationale still applies:
// pre-AppBinding captured key packages can never join a binding-carrying group, so stale
// blobs reject at restore rather than deep inside the peer's session setup). The byte
// returns to the floor; blobs from every prior cut wear bytes 2–4 and fail the header
// check, and the layout is disjoint enough from the retired v1 shape that a decode
// cannot alias.
// v2 adds the bootstrap-commitment routing table (`bootstrap_commitments`) to the archive, so a
// v1 blob decodes short and fails — a pre-release hard cut, regenerate the invitation.
const INVITATION_VERSION: u8 = 2;

/// The spawned-group forward table: an opaque caller-supplied spawn token → the spawned
/// session's receive-group classical (message-half) id. The token is whatever the caller
/// passed when the welcome was accepted — this library never interprets it (the Swift adapter uses the
/// app's combined-welcome digest, but any replay-stable byte string works).
pub(crate) type SpawnedGroups = BTreeMap<Vec<u8>, Vec<u8>>;

/// The processed-welcome ledger: SHA-256 of the exact welcome bytes the invitation accepted →
/// the spawned session's receive-group classical (message-half) id. Welcomes cannot be
/// assumed to arrive exactly once — a re-delivered welcome resolves here (content-keyed,
/// no host token convention needed) instead of erroring or re-spawning.
pub(crate) type ProcessedWelcomes = BTreeMap<Vec<u8>, Vec<u8>>;

/// The bootstrap-commitment routing table: `H(initiator's PQ bootstrap key package)` — the same
/// 32-byte commitment the acceptor was given and pinned — → the spawned session's receive-group
/// classical (message-half) id. Lets a KP′ that arrives as a §A.1 bootstrap envelope (contract 21,
/// carrying no session id) self-route to the session that owes A.3: the hash of
/// the framed KP′ resolves here. Content-keyed like `processed`; distinct so the two
/// preimages (welcome bytes vs. bootstrap KP) never collide.
pub(crate) type BootstrapCommitments = BTreeMap<Vec<u8>, Vec<u8>>;

// In its own module because the derive-generated impls reference the std `Result`, which the
// crate-local `Result` alias imported above would shadow.
mod wire {
    use mls_rs::mls_rs_codec::{self, MlsDecode, MlsEncode, MlsSize};
    use zeroize::Zeroizing;

    use crate::key_package_store::KeyPackageSecret;

    /// A self-contained combiner invitation. Both halves' signing keys and (published) key
    /// packages are always present; the cipher-suite pair lives in the `encode`/`decode` header.
    ///
    /// `last_resort` records the caller-chosen key-package lifetime: a last-resort invitation
    /// may accept many welcomes (its captured material is retained), while a single-use one is
    /// consumed after the first accept — at which point `classical_kpd`/`pq_kpd` are set to
    /// `None` so the archive no longer carries the spent secret material. See
    /// `two-mls-pq/src/key_packages.rs` for the consume/retain logic.
    ///
    /// The derived codec embeds each `KeyPackageData` via its own canonical MLS encoding — no
    /// field-by-field surgery, so it stays correct if mls-rs evolves the (non_exhaustive) struct.
    #[derive(Clone, MlsSize, MlsEncode, MlsDecode)]
    pub(crate) struct CombinerInvitation {
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub client_id: Vec<u8>,
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub classical_signing_key: Zeroizing<Vec<u8>>,
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub pq_signing_key: Zeroizing<Vec<u8>>,
        /// MLS-encoded (published) key package message for each half.
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub classical_public: Vec<u8>,
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub pq_public: Vec<u8>,
        /// Whether this invitation's key package is last-resort (retained across welcomes)
        /// rather than single-use (consumed after the first accept).
        pub last_resort: bool,
        /// Captured private key-package material for each half: (storage id, KeyPackageData).
        /// `None` once a single-use invitation has been consumed.
        pub classical_kpd: Option<KeyPackageSecret>,
        pub pq_kpd: Option<KeyPackageSecret>,
    }

    /// The persisted form of a `TwoMlsPqInvitation`: the per-invitation mutation counter, the
    /// framed invitation blob (kept framed so the version/suite header stays where
    /// `CombinerInvitation::decode` expects it), the consumed-remote ids, the spawned-group
    /// forward table, and the processed-welcome ledger.
    #[derive(MlsSize, MlsEncode, MlsDecode)]
    pub(super) struct InvitationArchive {
        /// Per-invitation monotonic mutation counter (see `InvitationInner::state_seq`),
        /// stamped onto every pushed blob and carried across a restore.
        pub(super) state_seq: u64,
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) invitation: Vec<u8>,
        pub(super) consumed: Vec<Vec<u8>>,
        pub(super) spawned: Vec<SpawnedEntry>,
        pub(super) processed: Vec<ProcessedEntry>,
        pub(super) bootstrap_commitments: Vec<BootstrapCommitmentEntry>,
    }

    /// One spawned-group forward-table entry: an opaque spawn token → the spawned
    /// session's receive-group classical (message-half) id.
    #[derive(MlsSize, MlsEncode, MlsDecode)]
    pub(super) struct SpawnedEntry {
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) token: Vec<u8>,
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) classical: Vec<u8>,
    }

    /// One processed-welcome ledger entry: SHA-256 of the accepted welcome bytes → the
    /// spawned session's receive-group classical (message-half) id.
    #[derive(MlsSize, MlsEncode, MlsDecode)]
    pub(super) struct ProcessedEntry {
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) digest: Vec<u8>,
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) classical: Vec<u8>,
    }

    /// One bootstrap-commitment routing entry: `H(initiator's PQ bootstrap key package)` → the
    /// spawned session's receive-group classical (message-half) id.
    #[derive(MlsSize, MlsEncode, MlsDecode)]
    pub(super) struct BootstrapCommitmentEntry {
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) commitment: Vec<u8>,
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) classical: Vec<u8>,
    }
}

pub(crate) use wire::CombinerInvitation;
use wire::InvitationArchive;

/// The decoded parts of an invitation archive: the invitation, the consumed-remote set, the
/// spawned-group forward table, the processed-welcome ledger, and the per-invitation mutation
/// counter. Named (rather than a bare tuple) so `decode_archive`'s signature stays readable.
pub(crate) type DecodedArchive = (
    CombinerInvitation,
    BTreeSet<Vec<u8>>,
    SpawnedGroups,
    ProcessedWelcomes,
    BootstrapCommitments,
    u64,
);

impl CombinerInvitation {
    /// Decode a stored invitation blob. Rejects a wrong version or a
    /// cipher-suite pair that is not this build's declared suite (an archive from another
    /// build/suite).
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        use crate::suite::TwoMlsSuite;
        let mut rest = match bytes {
            [INVITATION_VERSION, s0, s1, s2, s3, rest @ ..]
                if TwoMlsSuite::from_wire([*s0, *s1, *s2, *s3]) == Some(TwoMlsSuite::CURRENT) =>
            {
                rest
            }
            _ => return Err(TwoMlsPqError::ArchiveInvalid),
        };
        Self::mls_decode(&mut rest).map_err(|_| TwoMlsPqError::ArchiveInvalid)
    }
}

pub(crate) fn decode_archive(bytes: &[u8]) -> Result<DecodedArchive> {
    let mut rest = bytes;
    let archive =
        InvitationArchive::mls_decode(&mut rest).map_err(|_| TwoMlsPqError::ArchiveInvalid)?;
    if !rest.is_empty() {
        return Err(TwoMlsPqError::ArchiveInvalid);
    }
    let invitation = CombinerInvitation::decode(&archive.invitation)?;
    let consumed = archive.consumed.into_iter().collect();
    let spawned = archive
        .spawned
        .into_iter()
        .map(|e| (e.token, e.classical))
        .collect();
    let processed = archive
        .processed
        .into_iter()
        .map(|e| (e.digest, e.classical))
        .collect();
    let bootstrap_commitments = archive
        .bootstrap_commitments
        .into_iter()
        .map(|e| (e.commitment, e.classical))
        .collect();
    Ok((
        invitation,
        consumed,
        spawned,
        processed,
        bootstrap_commitments,
        archive.state_seq,
    ))
}

#[cfg(test)]
mod tests {
    use mls_rs::mls_rs_codec::MlsEncode;

    use super::wire::InvitationArchive;
    use super::*;
    use crate::{assert_err, assert_ok};

    /// The invitation blob inside a stored archive, and the archive around an edited blob.
    fn split(archive: &[u8]) -> (InvitationArchive, Vec<u8>) {
        use mls_rs::mls_rs_codec::MlsDecode;
        let wire = assert_ok!(InvitationArchive::mls_decode(&mut &*archive));
        let framed = wire.invitation.clone();
        (wire, framed)
    }

    fn rewrap(mut wire: InvitationArchive, framed: Vec<u8>) -> Vec<u8> {
        wire.invitation = framed;
        assert_ok!(wire.mls_encode_to_vec())
    }

    /// The v4 prerelease hard cut (the AppBinding capability cut): a stale-version
    /// invitation blob must be rejected at restore — loudly, instead of resurfacing
    /// later as an opaque mls-rs error when a binding-carrying initiator cannot add its
    /// pre-AppBinding key package (whose republished blob would wear the current
    /// `COMBINER_KEY_PACKAGE_VERSION` byte). The layout is unchanged across v3 → v4, so
    /// only the version byte gates — this pins that it does. Companion of the combiner
    /// key package's version pin (`test_decode_combiner_key_package_pins_version_3`).
    #[test]
    fn test_restore_rejects_stale_invitation_version() {
        let archive = crate::test_fixtures::invitation("v0.21.0", "anchor");
        let (wire, mut framed) = split(&archive);
        let (control, _) = split(&archive);
        // Pin the current cut (update alongside the const's changelog comment):
        // v2 added the bootstrap-commitment routing table.
        assert_eq!(framed[0], 2);
        assert_eq!(framed[0], INVITATION_VERSION);
        assert_ok!(crate::key_packages::TwoMlsPqInvitation::restore(rewrap(
            control,
            framed.clone()
        )));

        // A pre-floor-reset blob (the v0.3.0-era AppBinding cut wore byte 4):
        // identical layout, stale version byte. The framed decoder is the choke
        // point every restore funnels through…
        framed[0] = 4;
        assert_err!(
            CombinerInvitation::decode(&framed),
            TwoMlsPqError::ArchiveInvalid
        );

        // …and through the public boundary: an otherwise-valid archive wrapping the
        // stale blob fails `TwoMlsPqInvitation::restore` the same way.
        assert_err!(
            crate::key_packages::TwoMlsPqInvitation::restore(rewrap(wire, framed)),
            TwoMlsPqError::ArchiveInvalid
        );
    }

    /// An invitation blob whose cipher-suite pair is not this build's declared suite is
    /// rejected at restore, even when the version byte and layout are current.
    #[test]
    fn test_restore_rejects_wrong_suite() {
        let archive = crate::test_fixtures::invitation("v0.21.0", "anchor");
        let (wire, mut framed) = split(&archive);
        let (control, _) = split(&archive);
        assert_ok!(crate::key_packages::TwoMlsPqInvitation::restore(rewrap(
            control,
            framed.clone()
        )));

        framed[1] ^= 0xFF;
        assert_err!(
            CombinerInvitation::decode(&framed),
            TwoMlsPqError::ArchiveInvalid
        );
        assert_err!(
            crate::key_packages::TwoMlsPqInvitation::restore(rewrap(wire, framed)),
            TwoMlsPqError::ArchiveInvalid
        );
    }

    #[cfg(feature = "cryptokit")]
    fn encode(invitation: &CombinerInvitation) -> Result<Vec<u8>> {
        let mut out = vec![INVITATION_VERSION];
        out.extend_from_slice(&crate::suite::TwoMlsSuite::CURRENT.pair().to_wire());
        invitation
            .mls_encode(&mut out)
            .map_err(|_| TwoMlsPqError::ArchiveInvalid)?;
        Ok(out)
    }

    /// One kpd present, one dropped cannot arise (a consume clears both in one critical
    /// section), but must fail loudly rather than mint from a torn state.
    #[cfg(feature = "cryptokit")]
    #[test]
    fn test_migration_export_rejects_torn_kpd_state() {
        let archive = crate::test_fixtures::invitation("v0.21.0", "anchor");
        let (wire, framed) = split(&archive);
        let mut invitation = assert_ok!(CombinerInvitation::decode(&framed));
        assert!(invitation.classical_kpd.is_some() && invitation.pq_kpd.is_some());
        assert_ok!(
            assert_ok!(crate::key_packages::TwoMlsPqInvitation::restore(archive))
                .migration_export()
        );

        invitation.pq_kpd = None;
        let torn = assert_ok!(crate::key_packages::TwoMlsPqInvitation::restore(rewrap(
            wire,
            assert_ok!(encode(&invitation))
        )));
        assert_err!(torn.migration_export(), TwoMlsPqError::ArchiveInvalid);
    }
}
