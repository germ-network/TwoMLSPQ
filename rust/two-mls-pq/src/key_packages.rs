use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::invitation::{
    decode_archive, BootstrapCommitments, CombinerInvitation, ProcessedWelcomes, SpawnedGroups,
};
use crate::key_package_store::{CombinerClient, KeyPackageSecret, SyntheticKeyPackageStore};
use crate::{ClientId, Result, TwoMlsPqError};

/// Holds a principal (ClientId) and mints MLS key packages and invitations for
/// publication. The ClientId is the Basic Credential that identifies this principal as a
/// leaf node in MLS groups; the MLS signing key is generated internally and is
/// independent of it.
///
/// Unlike mls-rs's monolithic per-credential `Client`, this object is *not* the hub
/// for group operations: `generate_invitation` captures key-package private material
/// into a self-contained `TwoMlsPqInvitation` and purges this identity's copies, and
/// group state lives inside `TwoMlsPqSession`s (which hold their own internal client
/// objects). See the book's Concepts chapter for the object model.
///
/// Thin UniFFI wrapper around `apq::CombinerClient`; the MLS plumbing lives in the
/// `apq` crate.
pub(crate) struct TwoMlsPqPrincipal {
    inner: CombinerClient,
}

impl TwoMlsPqPrincipal {
    pub(crate) fn combiner(&self) -> &CombinerClient {
        &self.inner
    }

    /// Rebuild an identity from its archived signing keys (ClientId + each MLS half's
    /// signing key) and each half's retained key packages — a self-contained restore. Used
    /// by session archive/restore, where the MLS signing keys are session-owned state (the
    /// app owns only the opaque ClientId); the public halves are re-derived from the
    /// signing keys inside `from_key_packages`, giving byte-exact client continuity.
    ///
    /// The key-package stores carry any key package the client had minted but not yet
    /// consumed — critically the initiator's return-group key package, which the peer's
    /// return welcome addresses; without it a restored initiator could not join. Pass empty
    /// slices for a bare identity restore (e.g. a staged rotation successor).
    pub(crate) fn from_signing_keys(
        client_id: Vec<u8>,
        classical_signing_key: Zeroizing<Vec<u8>>,
        classical_key_packages: impl IntoIterator<Item = KeyPackageSecret>,
        pq_signing_key: Zeroizing<Vec<u8>>,
        pq_key_packages: impl IntoIterator<Item = KeyPackageSecret>,
    ) -> Result<Arc<Self>> {
        let inner = CombinerClient::from_key_packages(
            apq::ArchivedIdentity {
                client_id,
                classical_signing_key,
                classical_kp_store: SyntheticKeyPackageStore::preloaded(classical_key_packages),
                pq_signing_key,
                pq_kp_store: SyntheticKeyPackageStore::preloaded(pq_key_packages),
            },
            crate::providers::crypto_config(),
        )?;
        Ok(Arc::new(Self { inner }))
    }
}

impl TwoMlsPqPrincipal {
    /// The ClientId (opaque identity bytes) for this principal.
    pub(crate) fn client_id(&self) -> ClientId {
        ClientId {
            bytes: self.inner.client_id().to_vec(),
        }
    }
}

/// Paired key package bundle for the APQ/Combiner construction.
/// `classical` is MLS-encoded for suite 0x0003 (X25519+ChaCha20Poly1305);
/// `pq` is MLS-encoded for suite 0xFDEA (ML-KEM-768).
#[derive(Debug, Clone, uniffi::Record)]
pub struct CombinerKeyPackage {
    pub classical: Vec<u8>,
    pub pq: Vec<u8>,
}

/// One routing-table entry of a migration export: an opaque key (spawn token, welcome
/// digest, or bootstrap-KP commitment) → the spawned session's receive-group classical
/// (message-half) group id. Flat key/value form so the three tables share one record.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MigrationTableEntry {
    pub key: Vec<u8>,
    pub classical_group_id: Vec<u8>,
}

/// The identity + key-package half of a migration export (GER-2372 R2) — the Rust-side
/// image of twomlspq-swift's `MigratedIdentity`. All `*_secret_key` fields are PLAINTEXT
/// secret material (the caller seals any persisted form). `*_key_package` are BARE
/// RFC 9420 KeyPackage bytes. The PQ `*_secret_key` pair is the CryptoKit 96-byte
/// representation — see `TwoMlsPqInvitation::migration_export` for the provider constraint.
/// No `Debug`: the record holds plaintext key material, and a derived impl would print it.
#[derive(Clone, uniffi::Record)]
pub struct MigrationIdentity {
    pub signing_key: Vec<u8>,
    pub pq_signing_key: Vec<u8>,
    pub signature_key: Vec<u8>,
    pub pq_signature_key: Vec<u8>,
    pub classical_leaf_secret_key: Vec<u8>,
    pub classical_init_secret_key: Vec<u8>,
    pub pq_leaf_secret_key: Vec<u8>,
    pub pq_init_secret_key: Vec<u8>,
    pub classical_key_package: Vec<u8>,
    pub pq_key_package: Vec<u8>,
}

/// The full migration export of one invitation (GER-2372 R2): `TwoMlsPqInvitation::
/// migration_export`'s return. `identity` is `None` for a spent single-use invitation
/// (the twomlspq-swift mint then takes `identity: nil`). The tables are flat
/// `SwiftInvitationTableEntry` lists; the Swift side rebuilds its dictionaries from them.
/// No `Debug` (transitively): the identity block holds plaintext key material.
#[derive(Clone, uniffi::Record)]
pub struct MigrationExport {
    pub client_id: Vec<u8>,
    pub last_resort: bool,
    pub state_seq: u64,
    pub identity: Option<MigrationIdentity>,
    pub forward_table: Vec<MigrationTableEntry>,
    pub processed_welcomes: Vec<MigrationTableEntry>,
    pub bootstrap_routing: Vec<MigrationTableEntry>,
    pub consumed_remotes: Vec<Vec<u8>>,
}

/// Version tag for the opaque combiner key-package encoding.
///
/// v1: bespoke u32-LE framing, classical then pq.
/// v2 (-02 conformance): the payload is the draft-02 §7 `APQKeyPackage`
/// TLS shape — `t_key_package` then `pq_key_package` as variable-length vectors
/// (MLS codec), each carrying the standard MLSMessage-encoded KeyPackage — enclosed in
/// Germ's version byte. v2 also marks the capability cut: leaves generated at v2
/// advertise the APQInfo extension and AppDataUpdate proposal types, which v1-era
/// leaves lack, so v1 blobs are rejected outright (prerelease hard-cut policy).
/// v3 (payload unchanged): the AppBinding capability cut. Leaves generated at v3
/// advertise the AppBinding GroupContext extension type (0xF0A2), which v2-era leaves
/// lack — a binding-carrying group can never admit one — so v2 blobs are rejected
/// outright (same prerelease hard-cut).
const COMBINER_KEY_PACKAGE_VERSION: u8 = 3;

// In its own module because the derive-generated impls reference the std `Result`,
// which the crate-local `Result` alias would shadow (same pattern as `archive_wire`).
mod kp_wire {
    use mls_rs::mls_rs_codec::{self, MlsDecode, MlsEncode, MlsSize};

    /// draft-ietf-mls-combiner-02 §7 `APQKeyPackage`: the traditional half first, then
    /// the PQ half, as TLS variable-length vectors.
    #[derive(MlsSize, MlsEncode, MlsDecode)]
    pub(super) struct ApqKeyPackageWire {
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) t_key_package: Vec<u8>,
        #[mls_codec(with = "mls_rs_codec::byte_vec")]
        pub(super) pq_key_package: Vec<u8>,
    }
}

/// Decode a stored combiner key package blob back into the key package pair.
#[uniffi::export]
pub fn decode_combiner_key_package(bytes: Vec<u8>) -> Result<CombinerKeyPackage> {
    use mls_rs::mls_rs_codec::MlsDecode;
    let (&version, mut rest) = bytes
        .split_first()
        .ok_or(TwoMlsPqError::InvalidKeyPackage)?;
    if version != COMBINER_KEY_PACKAGE_VERSION {
        return Err(TwoMlsPqError::InvalidKeyPackage);
    }
    let wire = kp_wire::ApqKeyPackageWire::mls_decode(&mut rest)
        .map_err(|_| TwoMlsPqError::InvalidKeyPackage)?;
    if !rest.is_empty() {
        return Err(TwoMlsPqError::InvalidKeyPackage);
    }
    Ok(CombinerKeyPackage {
        classical: wire.t_key_package,
        pq: wire.pq_key_package,
    })
}

/// The receiving/holding side of a published combiner key package: a self-contained
/// invitation that owns one key package's private material plus the signing identity, and
/// can turn a remote initiator's welcome into a session with no live `TwoMlsPqPrincipal`. The
/// Rust analogue of the classical `MLSInvitationClientV2`.
///
/// The private key-package material lives here (not in a `TwoMlsPqPrincipal`); each `receive`
/// rebuilds a stateless client from the archived invitation. A *last-resort* invitation can
/// service multiple welcomes (its key package is retained), bounded only by the per-remote
/// at-most-once guard; a *single-use* invitation accepts exactly one welcome, then drops its
/// key package (a later `receive` fails `InvitationSpent`). A remote whose welcome has
/// already been consumed is rejected with `DuplicateWelcome`.
/// All of a `TwoMlsPqInvitation`'s mutable state, behind one lock so `receive` runs its
/// whole critical section (checks → join → commit) under a single acquisition — no
/// cross-lock ordering to reason about, and no rollback: every fallible step happens
/// before the first field is mutated, so an error path leaves this untouched.
struct InvitationInner {
    /// The self-contained invitation. A single-use invitation mutates it (the captured
    /// key package is dropped once consumed); a last-resort one never does.
    invitation: CombinerInvitation,
    /// Remote client ids already turned into a session — the transport at-most-once guard.
    /// A `BTreeSet` for deterministic encoding; persisted so the guard survives a restore.
    consumed: BTreeSet<Vec<u8>>,
    /// The forward table: opaque spawn token → the spawned session's receive-group ids. A
    /// replayed initial frame decodes to a token already here; the caller routes it to the
    /// owning session instead of treating it as a fresh welcome. Persisted.
    spawned: SpawnedGroups,
    /// The processed-welcome ledger: SHA-256 of each accepted welcome's exact bytes → the
    /// spawned session's receive-group classical id. Welcomes cannot be assumed to arrive
    /// exactly once; a re-delivered welcome resolves here (content-keyed — no host token
    /// convention required, unlike `spawned`) instead of erroring or re-spawning. Persisted.
    processed: ProcessedWelcomes,
    /// The bootstrap-commitment routing table: `H(initiator's PQ bootstrap key package)` → the
    /// spawned session's receive-group classical id. A KP′ that arrives as a §A.1 bootstrap
    /// envelope (carrying no session id) self-routes here via `bootstrap_kp_group_id` instead of
    /// needing a rendezvous side-band. Content-keyed like `processed`. Persisted.
    bootstrap_commitments: BootstrapCommitments,
    /// Per-invitation monotonic mutation counter, bumped once per state-advancing call (a
    /// successful `receive`). Serialized in the archive so it continues across a restore and
    /// stamps each pushed blob. `u64` so it cannot overflow; the bump is a `checked_add` that
    /// stops persisting rather than wrapping (the crate denies panic).
    state_seq: u64,
}

#[derive(uniffi::Object)]
pub struct TwoMlsPqInvitation {
    // One lock over all mutable state (see `InvitationInner`): a single-use `receive`
    // mutates the captured key package, the consumed set, the forward table, and the
    // processed ledger together, so guarding them as one unit keeps the critical section
    // atomic and rollback-free. Persisted fields survive `archive()`/restore.
    inner: Mutex<InvitationInner>,
}

#[uniffi::export]
impl TwoMlsPqInvitation {
    /// Materialise a live invitation from its serialised archive bytes. Named `restore`,
    /// not `new`: the state lives in the bytes and this mints none of it (mirrors the
    /// session's `restore`).
    #[uniffi::constructor]
    pub fn restore(archive: Vec<u8>) -> Result<Arc<Self>> {
        let (invitation, consumed, spawned, processed, bootstrap_commitments, state_seq) =
            decode_archive(&archive)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(InvitationInner {
                invitation,
                consumed,
                spawned,
                processed,
                bootstrap_commitments,
                state_seq,
            }),
        }))
    }

    /// Export this invitation as the migration payload for the twomlspq-swift mint path
    /// (GER-2372 R2): everything `InvitationMigration.mintArchive` needs — the signing
    /// identity and both halves' key-package material, plus the persisted routing tables.
    /// `identity` is `None` once a single-use invitation has been consumed (its key-package
    /// material is gone); the caller then mints an `identity: nil` archive.
    ///
    /// Emits PLAINTEXT SECRET material (signing keys, HPKE secret keys) — the caller seals:
    /// the host is responsible for encrypting any persisted form. The signature PUBLIC keys are derived here from the
    /// stored secrets so the payload is byte-complete for the mint's cross-checks.
    ///
    /// PQ HPKE secret keys are exported in the **CryptoKit private-key representation**
    /// (96 B, `integrityCheckedRepresentation`) — correct only under the `cryptokit`
    /// provider build. Under `awslc` the stored form is the 2400 B FIPS-203 decapsulation
    /// key and the twomlspq-swift mint (CryptoKit-backed) rejects it as `archiveInvalid`.
    /// The key-package bytes are the BARE RFC 9420 `KeyPackage` (mls-rs's
    /// `KeyPackageData.key_package_bytes`), NOT the MLSMessage-framed form this object
    /// publishes via `combiner_key_package`.
    pub fn migration_export(&self) -> Result<MigrationExport> {
        use mls_rs::mls_rs_codec::MlsDecode;

        let inner = self.lock();
        let invitation = &inner.invitation;

        let identity = match (&invitation.classical_kpd, &invitation.pq_kpd) {
            (Some(classical_kpd), Some(pq_kpd)) => {
                // Both halves drop together on consume; a half-and-half state cannot arise
                // (the consume path sets both `None` in one critical section).
                let classical_kp =
                    mls_rs::KeyPackage::mls_decode(&mut &classical_kpd.1.key_package_bytes[..])
                        .map_err(|_| TwoMlsPqError::ArchiveInvalid)?;
                let pq_kp = mls_rs::KeyPackage::mls_decode(&mut &pq_kpd.1.key_package_bytes[..])
                    .map_err(|_| TwoMlsPqError::ArchiveInvalid)?;
                // The identity bytes pinned into both halves' leaf credentials must agree
                // with the invitation's own ClientId — the mint cross-checks all three.
                for kp in [&classical_kp, &pq_kp] {
                    let basic = kp
                        .signing_identity()
                        .credential
                        .as_basic()
                        .ok_or(TwoMlsPqError::ArchiveInvalid)?;
                    if basic.identifier != invitation.client_id {
                        return Err(TwoMlsPqError::ArchiveInvalid);
                    }
                }

                // The stored Ed25519 secrets use the mls-rs provider convention, which
                // differs by backend: the cryptokit bridge stores `raw ‖ public` (64 B),
                // awslc stores the bare raw (32 B). The migration consumer (twomlspq-swift)
                // wants the BARE rawRepresentation, so normalise here — take the leading
                // 32 bytes when the stored form is the 64-B cryptokit one. The mint's
                // `derivedEd25519Public` re-derivation cross-checks the result.
                let bare_ed25519 = |stored: &[u8]| -> Result<Vec<u8>> {
                    match stored.len() {
                        32 => Ok(stored.to_vec()),
                        64 => Ok(stored[..32].to_vec()),
                        _ => Err(TwoMlsPqError::ArchiveInvalid),
                    }
                };
                let classical_signing_key = bare_ed25519(&invitation.classical_signing_key)?;
                let pq_signing_key = bare_ed25519(&invitation.pq_signing_key)?;

                // The signature publics ride the decoded key packages' own signing
                // identities — the SAME source the twomlspq-swift mint cross-checks
                // against, so a wrong map cannot slide past as a consistent pair.
                let classical_signature_key = classical_kp
                    .signing_identity()
                    .signature_key
                    .as_bytes()
                    .to_vec();
                let pq_signature_key = pq_kp.signing_identity().signature_key.as_bytes().to_vec();

                // HPKE secret representation guard: classical halves are X25519 raw
                // (32 B), PQ halves the CryptoKit 96-B representation. Anything else
                // (an awslc build's 2400-B decapsulation keys) fails HERE, at the
                // export, instead of surfacing three layers away as an opaque Swift
                // `archiveInvalid`.
                for (len, bytes) in [
                    (32, &classical_kpd.1.leaf_node_key),
                    (32, &classical_kpd.1.init_key),
                    (96, &pq_kpd.1.leaf_node_key),
                    (96, &pq_kpd.1.init_key),
                ] {
                    if bytes.len() != len {
                        return Err(TwoMlsPqError::ArchiveInvalid);
                    }
                }

                Some(MigrationIdentity {
                    signing_key: classical_signing_key,
                    pq_signing_key,
                    signature_key: classical_signature_key,
                    pq_signature_key,
                    classical_leaf_secret_key: classical_kpd.1.leaf_node_key.to_vec(),
                    classical_init_secret_key: classical_kpd.1.init_key.to_vec(),
                    pq_leaf_secret_key: pq_kpd.1.leaf_node_key.to_vec(),
                    pq_init_secret_key: pq_kpd.1.init_key.to_vec(),
                    classical_key_package: classical_kpd.1.key_package_bytes.clone(),
                    pq_key_package: pq_kpd.1.key_package_bytes.clone(),
                })
            }
            (None, None) => None,
            // Half-and-half is unreachable (consume drops both together) but must fail
            // loudly rather than mint from a torn state.
            _ => return Err(TwoMlsPqError::ArchiveInvalid),
        };

        Ok(MigrationExport {
            client_id: invitation.client_id.clone(),
            last_resort: invitation.last_resort,
            state_seq: inner.state_seq,
            identity,
            forward_table: inner
                .spawned
                .iter()
                .map(|(token, classical)| MigrationTableEntry {
                    key: token.clone(),
                    classical_group_id: classical.clone(),
                })
                .collect(),
            processed_welcomes: inner
                .processed
                .iter()
                .map(|(digest, classical)| MigrationTableEntry {
                    key: digest.clone(),
                    classical_group_id: classical.clone(),
                })
                .collect(),
            bootstrap_routing: inner
                .bootstrap_commitments
                .iter()
                .map(|(commitment, classical)| MigrationTableEntry {
                    key: commitment.clone(),
                    classical_group_id: classical.clone(),
                })
                .collect(),
            consumed_remotes: inner.consumed.iter().cloned().collect(),
        })
    }
}

impl TwoMlsPqInvitation {
    /// Lock the invitation's single state cell, recovering from a poisoned mutex (the guarded
    /// data is plain records; a panic mid-update can't leave it torn). Every method takes this
    /// one guard — `receive` holds it across its whole critical section, so there is no
    /// cross-lock ordering and no rollback to reason about.
    fn lock(&self) -> std::sync::MutexGuard<'_, InvitationInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use crate::{assert_err, assert_ok};

    // Migration happy path requires the CryptoKit 96-byte ML-KEM representation;
    // an awslc build uses 2400-byte decapsulation keys that trip migration_export
    // length guards by design (migration targets the CryptoKit-based swift engine).
    #[cfg(feature = "cryptokit")]
    #[test]
    fn test_migration_export_carries_identity_and_bare_key_packages() {
        use crate::assert_some;
        let invitation = assert_ok!(super::TwoMlsPqInvitation::restore(
            crate::test_fixtures::invitation("v0.21.0", "anchor")
        ));
        let export = assert_ok!(invitation.migration_export());
        assert!(!export.client_id.is_empty());
        assert!(export.last_resort);
        assert!(export.identity.is_some());
        let identity = export.identity.unwrap();

        // The exported key packages are the BARE RFC 9420 KeyPackages — the same bytes
        // the published MLSMessage frames carry inside (mls-rs writes `key_package_bytes`
        // bare; `classical_public`/`pq_public` wrap them in an MlsMessage).
        let published = assert_ok!(super::decode_combiner_key_package(
            crate::test_fixtures::published_key_package("v0.21.0", "anchor")
        ));
        use mls_rs::mls_rs_codec::MlsEncode;
        for (bare, framed) in [
            (&identity.classical_key_package, &published.classical),
            (&identity.pq_key_package, &published.pq),
        ] {
            // The framed public must decode as a key package message; its inner
            // re-encode must be the exact bare bytes the export carries.
            let kp = assert_some!(mls_rs::MlsMessage::from_bytes(framed)
                .ok()
                .and_then(|m| m.into_key_package()));
            let bare_from_frame = assert_ok!(kp.mls_encode_to_vec());
            assert_eq!(bare, &bare_from_frame);
        }

        // The exported signature publics are the PUBLICS THE PUBLISHED KEY PACKAGES
        // carry — the independent source the export must agree with (a self-re-derive
        // through the same provider call would be tautological). Decoded from the
        // published frames so the check binds secret → key package, exactly as the
        // twomlspq-swift mint does downstream.
        for (framed, exported) in [
            (&published.classical, &identity.signature_key),
            (&published.pq, &identity.pq_signature_key),
        ] {
            let kp = assert_some!(mls_rs::MlsMessage::from_bytes(framed)
                .ok()
                .and_then(|m| m.into_key_package()));
            assert_eq!(exported, kp.signing_identity().signature_key.as_bytes());
        }

        // A fresh invitation has no routing state to export.
        assert!(export.forward_table.is_empty());
        assert!(export.processed_welcomes.is_empty());
        assert!(export.bootstrap_routing.is_empty());
        assert!(export.consumed_remotes.is_empty());
    }

    /// A single-use invitation whose key package was consumed exports no identity.
    #[cfg(feature = "cryptokit")]
    #[test]
    fn test_migration_export_spent_single_use_has_no_identity() {
        let unspent = assert_ok!(super::TwoMlsPqInvitation::restore(
            crate::test_fixtures::invitation("v0.21.0", "card")
        ));
        assert!(assert_ok!(unspent.migration_export()).identity.is_some());
        let spent = assert_ok!(super::TwoMlsPqInvitation::restore(
            crate::test_fixtures::invitation("v0.21.0", "card-spent")
        ));
        assert!(assert_ok!(spent.migration_export()).identity.is_none());
    }

    #[test]
    fn test_invitation_new_rejects_malformed_archive() {
        let archive = crate::test_fixtures::invitation("v0.21.0", "anchor");
        assert_ok!(super::TwoMlsPqInvitation::restore(archive.clone()));

        assert_err!(
            super::TwoMlsPqInvitation::restore(vec![0xFF, 0xFF, 0xFF]),
            crate::TwoMlsPqError::ArchiveInvalid
        );
        assert_err!(
            super::TwoMlsPqInvitation::restore(archive[..archive.len() - 1].to_vec()),
            crate::TwoMlsPqError::ArchiveInvalid
        );
        let mut trailing = archive;
        trailing.push(0);
        assert_err!(
            super::TwoMlsPqInvitation::restore(trailing),
            crate::TwoMlsPqError::ArchiveInvalid
        );
    }

    #[test]
    fn test_decode_combiner_key_package_rejects_malformed() {
        let encoded = crate::test_fixtures::published_key_package("v0.21.0", "anchor");
        let decoded = assert_ok!(super::decode_combiner_key_package(encoded.clone()));
        assert!(!decoded.classical.is_empty() && !decoded.pq.is_empty());

        // Empty and wrong-version inputs.
        assert_err!(
            super::decode_combiner_key_package(vec![]),
            crate::TwoMlsPqError::InvalidKeyPackage
        );
        assert_err!(
            super::decode_combiner_key_package(vec![0xFF, 0x00, 0x00, 0x00, 0x00]),
            crate::TwoMlsPqError::InvalidKeyPackage
        );

        // Truncated and trailing-garbage framings.
        assert_err!(
            super::decode_combiner_key_package(encoded[..encoded.len() - 1].to_vec()),
            crate::TwoMlsPqError::InvalidKeyPackage
        );
        let mut trailing = encoded;
        trailing.push(0x00);
        assert_err!(
            super::decode_combiner_key_package(trailing),
            crate::TwoMlsPqError::InvalidKeyPackage
        );
    }

    /// The combiner key package encoding is pinned at v3: blobs framed with any prior
    /// version byte are rejected outright (v2 leaves lack the AppBinding advertisement, v1
    /// the APQInfo/AppDataUpdate ones).
    #[test]
    fn test_decode_combiner_key_package_pins_version_3() {
        let encoded = crate::test_fixtures::published_key_package("v0.21.0", "anchor");
        assert_eq!(encoded[0], 3, "version byte is 3");
        let kp = assert_ok!(super::decode_combiner_key_package(encoded.clone()));

        // A v2 blob (identical payload, pre-AppBinding capability cut) is rejected.
        let mut v2 = encoded;
        v2[0] = 2;
        assert_err!(
            super::decode_combiner_key_package(v2),
            crate::TwoMlsPqError::InvalidKeyPackage
        );

        // A v1 blob (old bespoke framing) is rejected.
        let mut v1 = vec![1u8];
        v1.extend_from_slice(&(kp.classical.len() as u32).to_le_bytes());
        v1.extend_from_slice(&kp.classical);
        v1.extend_from_slice(&(kp.pq.len() as u32).to_le_bytes());
        v1.extend_from_slice(&kp.pq);
        assert_err!(
            super::decode_combiner_key_package(v1),
            crate::TwoMlsPqError::InvalidKeyPackage
        );
    }
}
