use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::invitation::{
    combiner_from_invitation, decode_archive, encode_archive, generate_combiner_invitation,
    BootstrapCommitments, CombinerInvitation, ProcessedWelcomes, SpawnedGroups,
};
use crate::key_package_store::{
    CombinerClient, KeyPackageSecret, MlsClient, PqMlsClient, SyntheticKeyPackageStore,
};
use crate::session::TwoMlsPqSession;
use crate::{ClientId, MlsCipherSuite, MlsGroupId, Result, TwoMlsPqError};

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
pub struct TwoMlsPqPrincipal {
    inner: CombinerClient,
}

impl TwoMlsPqPrincipal {
    pub(crate) fn combiner(&self) -> &CombinerClient {
        &self.inner
    }

    /// Rebuild a stateless client from an invitation's captured signing identity + key
    /// package secrets (used by `TwoMlsPqInvitation::receive`).
    pub(crate) fn from_combiner_invitation(inv: &CombinerInvitation) -> Result<Arc<Self>> {
        let inner = combiner_from_invitation(inv)?;
        Ok(Arc::new(Self { inner }))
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

    pub(crate) fn classical(&self) -> &MlsClient {
        self.inner.classical()
    }

    pub(crate) fn pq(&self) -> &PqMlsClient {
        self.inner.pq()
    }
}

impl TwoMlsPqPrincipal {
    /// Create a TwoMlsPqPrincipal for the given ClientId, generating a fresh signing
    /// key internally. `client_id` is opaque identity bytes, independent of any key.
    pub fn new(client_id: Vec<u8>) -> Result<Arc<Self>> {
        let inner = CombinerClient::new(client_id, crate::providers::crypto_config())?;
        Ok(Arc::new(Self { inner }))
    }

    /// The ClientId (opaque identity bytes) for this principal.
    pub fn client_id(&self) -> ClientId {
        ClientId {
            bytes: self.inner.client_id().to_vec(),
        }
    }

    /// Generate a fresh KeyPackage for the given cipher suite.
    /// Returns the KeyPackage as an RFC 9420 `MLSMessage` (`mls_key_package`), ready to publish.
    /// The corresponding HPKE private key is retained internally for group joins.
    pub fn generate_key_package(&self, suite: Arc<MlsCipherSuite>) -> Result<Vec<u8>> {
        match suite.value() {
            MlsCipherSuite::DHKEM_X25519_CHACHA => {
                Ok(self.inner.generate_classical_key_package()?)
            }
            MlsCipherSuite::ML_KEM_768 => Ok(self.inner.generate_pq_key_package()?),
            _ => Err(TwoMlsPqError::Mls),
        }
    }

    /// Generate a paired classical (0x0003) + PQ (0xFDEA) key package bundle
    /// for use in the APQ/Combiner construction.
    pub fn generate_combiner_key_package(&self) -> Result<CombinerKeyPackage> {
        let classical = self.generate_key_package(MlsCipherSuite::x25519_chacha())?;
        let pq = self.generate_key_package(MlsCipherSuite::ml_kem_768())?;
        Ok(CombinerKeyPackage { classical, pq })
    }

    /// Generate a combiner key package and capture it, with the signing identity, into a
    /// self-contained [`TwoMlsPqInvitation`] archive. The identity keeps no key-package
    /// private data — the Invitation owns it. Publish the invitation's `combinerKeyPackage`
    /// and reconstruct the receiving side with `TwoMlsPqInvitation(archive:)`.
    ///
    /// `last_resort` chooses the key package's lifetime, which TwoMLS manages itself rather
    /// than via mls-rs's on-the-wire last-resort extension: `true` retains the key package so
    /// the invitation can accept many welcomes; `false` makes it single-use (consumed, and its
    /// secret material dropped from the archive, after the first accepted session — a later
    /// `receive` then fails `InvitationSpent`).
    pub fn generate_invitation(&self, last_resort: bool) -> Result<Vec<u8>> {
        encode_archive(
            &generate_combiner_invitation(&self.inner, last_resort)?,
            &BTreeSet::new(),
            &SpawnedGroups::new(),
            &ProcessedWelcomes::new(),
            &BootstrapCommitments::new(),
            // A freshly generated invitation starts at seq 0 (no mutations yet); a sink is
            // attached later via `install_sink`, which pushes the baseline at this seq.
            0,
        )
    }
}

/// Fields extracted from an MLS-encoded KeyPackage message.
#[derive(Debug)]
pub struct MlsKeyPackage {
    pub client_id: ClientId,
    pub cipher_suite: Arc<MlsCipherSuite>,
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

/// Parsed identities from a `CombinerKeyPackage`.
/// Both components must share the same `client_id`; mismatched identities are rejected.
#[derive(Debug)]
pub struct ParsedCombinerKeyPackage {
    pub client_id: ClientId,
    pub classical_suite: Arc<MlsCipherSuite>,
    pub pq_suite: Arc<MlsCipherSuite>,
}

/// Parse an MLS-encoded KeyPackage and extract its client identity and cipher suite.
/// Use `is_combiner_pq` on the returned suite to decide which library should handle it.
pub fn parse_mls_key_package(bytes: Vec<u8>) -> Result<MlsKeyPackage> {
    let msg =
        mls_rs::MlsMessage::from_bytes(&bytes).map_err(|_| TwoMlsPqError::InvalidKeyPackage)?;

    let kp = msg
        .into_key_package()
        .ok_or(TwoMlsPqError::InvalidKeyPackage)?;

    let suite_value = u16::from(kp.cipher_suite);
    let cipher_suite = MlsCipherSuite::new(suite_value);

    let basic = kp
        .signing_identity()
        .credential
        .as_basic()
        .ok_or(TwoMlsPqError::InvalidKeyPackage)?;

    let client_id = ClientId {
        bytes: basic.identifier.clone(),
    };

    Ok(MlsKeyPackage {
        client_id,
        cipher_suite,
    })
}

/// Parse and validate a combiner key package pair.
/// Returns an error if the two components do not share the same client identity.
pub fn parse_combiner_key_package(kp: CombinerKeyPackage) -> Result<ParsedCombinerKeyPackage> {
    let classical = parse_mls_key_package(kp.classical)?;
    let pq = parse_mls_key_package(kp.pq)?;

    if classical.client_id != pq.client_id {
        return Err(TwoMlsPqError::InvalidKeyPackage);
    }

    Ok(ParsedCombinerKeyPackage {
        client_id: classical.client_id,
        classical_suite: classical.cipher_suite,
        pq_suite: pq.cipher_suite,
    })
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

/// Encode a combiner key package pair into one opaque blob for publication: the -02 §7
/// `APQKeyPackage` TLS encoding inside Germ's version byte. The abstraction layer above
/// carries the pair as a single `Data`; only TwoMLSPQ reads the halves back out (see
/// [`decode_combiner_key_package`]).
pub fn encode_combiner_key_package(key_package: CombinerKeyPackage) -> Vec<u8> {
    use mls_rs::mls_rs_codec::MlsEncode;
    let wire = kp_wire::ApqKeyPackageWire {
        t_key_package: key_package.classical,
        pq_key_package: key_package.pq,
    };
    let mut out = vec![COMBINER_KEY_PACKAGE_VERSION];
    // Encoding two in-memory byte vectors is infallible in practice; an allocation
    // failure would abort long before this.
    out.extend_from_slice(&wire.mls_encode_to_vec().unwrap_or_default());
    out
}

/// Decode an [`encode_combiner_key_package`] blob back into the key package pair.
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

/// Reader for the u32-LE framing used by the HPKE envelope below. Published wire data,
/// so it keeps its byte-stable bespoke framing rather than the MLS codec used by the
/// archive formats.
fn take_bytes(rest: &mut &[u8]) -> Option<Vec<u8>> {
    let len = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
    *rest = &rest[4..];
    let v = rest.get(..len)?.to_vec();
    *rest = &rest[len..];
    Some(v)
}

/// The two components of an HPKE one-shot seal. Kept separate (like
/// `TwoMlsPqInvitation::hpke_open`'s inputs) so the outer wire framing stays with the
/// caller.
#[derive(Debug)]
pub struct HpkeSealed {
    pub kem_output: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Inner authenticated leading tag of the §A.1 establishment vector — the FIRST BYTE OF THE
/// HPKE-SEALED PLAINTEXT, not an outer wire byte. Since contract 21 the envelope blob carries
/// no outer tag (`[u32-LE kem_len][kem_output][ciphertext]`); the establishment reply and the
/// parallel bootstrap-KP frame (Part 3) share that outer shape and are told apart only AFTER
/// HPKE-open, by this leading byte (0x07 = establishment vector) vs. `PQ_BOOTSTRAP_KP_TAG`
/// (0x13 = bootstrap KP), the way the 0x03 message frame's staple slot self-discriminates on
/// its first byte. The transport channel — invitation address → HPKE-open, session address →
/// session frame — already routes the blob to the right opener, so no observable OUTER
/// discriminator is needed or wanted (`frames.rs`: "header encryption seals every blob, so a
/// tag is never observed"; an outer tag would only fingerprint which frames carry PQ material).
///
/// Allocated out of the shared odd-tag space (it heads the A.1 band) but declared here rather
/// than in `session::frames`, because the establishment vector is not a session frame.
/// `frames::tests::BANDS` is where the whole space is visible at once and where the
/// distinctness this doc claims is actually enforced — asserting it in prose is how 0x15 got
/// claimed twice once already.
pub const ESTABLISHMENT_VECTOR_TAG: u8 = 0x07;

/// The establishment vector of a §A.1 envelope — the `OpenedInitial::Establishment` payload
/// after `TwoMlsPqInvitation::open_initial` (or `decode_initial_plaintext` on an
/// already-HPKE-opened plaintext whose inner leading tag is `ESTABLISHMENT_VECTOR_TAG`).
/// Every section is optional on the wire (empty = absent); which are populated follows the
/// either/or rule on `seal_initial_envelope`:
/// - `app_payload` — the host's app-layer welcome. When present it is establishment-
///   self-sufficient (carries the MLS welcome, the initiator's CLASSICAL return key
///   package, and the bootstrap KP commitment inside, e.g. a signed identity
///   envelope), and the bare sections below are absent.
/// - `welcome` — the bare MLS `APQWelcome_A` to hand to `receive` (no app payload).
/// - `return_key_package` — the initiator's CLASSICAL return key package, a bare MLS
///   KeyPackage message handed to `receive` as-is (§A.1: the return group starts
///   classical-only; the initiator's PQ key package travels in A.3, pinned by the
///   bootstrap KP commitment).
/// - `stapled_message` — a pre-establishment app message (`[0x09][ASG-cl ciphertext]` —
///   sealed in the initiator's send group),
///   re-stapled on every initiator frame until establishment; hand it to the spawned
///   session's `process_incoming` AFTER the join (fail-open: it is an optional early
///   delivery — the sender re-sends until its first commit).
///
/// The BARE shape (`welcome` + `return_key_package`, no `app_payload`) is deliberately NOT
/// establishment-self-sufficient — it carries no bootstrap-KP-commitment section. That is by
/// design, not an omission: the commitment is only meaningful read from the host's SIGNED
/// establishment payload, so the acceptor always receives it as a required SEPARATE argument
/// to `receive`/`accept` (`bootstrap_kp_commitment`), delivered by the host out-of-band. A
/// commitment section here would put security-load-bearing bytes on the envelope's
/// UNAUTHENTICATED channel (see `seal_initial_envelope`), and would need a fifth
/// `InitialFrame` field — an FFI shape change. So the bare shape stays a routing/transport
/// hint; the app path is unaffected, since it uses the self-sufficient `app_payload`.
#[derive(Debug)]
pub struct InitialFrame {
    pub app_payload: Option<Vec<u8>>,
    pub welcome: Option<Vec<u8>>,
    pub return_key_package: Option<Vec<u8>>,
    pub stapled_message: Option<Vec<u8>>,
}

/// The result of opening a §A.1 envelope blob (`TwoMlsPqInvitation::open_initial`, or
/// `decode_initial_plaintext` on an HPKE-opened plaintext). The envelope carries NO outer
/// wire tag (contract 21); the inner authenticated leading tag of the HPKE plaintext selects
/// the variant — the same channel-routes-then-inner-tag-dispatches pattern the whole tag
/// space follows (see [`ESTABLISHMENT_VECTOR_TAG`]).
#[derive(Debug)]
pub enum OpenedInitial {
    /// Leading tag `ESTABLISHMENT_VECTOR_TAG` (0x07): the establishment reply's four optional
    /// sections (see [`InitialFrame`]).
    Establishment { frame: InitialFrame },
    /// Leading tag `PQ_BOOTSTRAP_KP_TAG` (0x13): the initiator's A.3 bootstrap frame delivered
    /// IN PARALLEL with the reply (Part 3). The pre-commitment fixed the KP bytes at
    /// `initiate`, so the initiator ships its A.3 KP′ alongside the establishment reply
    /// instead of waiting a round trip for A.3's first send. `frame` is the VERBATIM
    /// `[0x13][KP′ …]` side-band frame `pq_bootstrap_respond` consumes — only the OUTER
    /// framing differed (the §A.1 HPKE envelope here vs. the header-sealed side-band in
    /// steady state). The receiver holds it UNTIL the reply establishes the session, then
    /// feeds it to `pq_bootstrap_respond`, which enforces it against the anchor-signed
    /// commitment.
    BootstrapKp { frame: Vec<u8> },
}

/// HPKE-seal `plaintext` to a published combiner key package's **PQ half** and frame it as the
/// raw §A.1 envelope blob `[u32-LE kem_output_len][kem_output][ciphertext]` — NO outer tag
/// (retired at contract 21). Both §A.1 frame kinds use this identical outer shape: the
/// establishment reply (`seal_initial_envelope`, plaintext led by `ESTABLISHMENT_VECTOR_TAG`)
/// and the parallel bootstrap-KP frame (`pq_bootstrap_envelope`, plaintext = the verbatim
/// `[0x13][KP′]` side-band frame). They are told apart only AFTER HPKE-open, by the inner
/// authenticated leading tag. The fresh HPKE ephemeral per call makes each blob unlinkable
/// (uniform pre-establishment traffic — every re-send is a distinct envelope).
///
/// The AAD is the declared suite's envelope framing (contract 22) — [`envelope_framing_aad`],
/// the one exported derivation the opener and split-path hosts share; never transmitted.
///
/// Borrows both inputs: this runs per outbound frame pre-establishment (every `encrypt`
/// re-seal and every `pq_bootstrap_envelope` re-send), so it must not force the caller to
/// clone the KB-sized retained frame or the key package per send.
pub(crate) fn seal_hpke_blob(
    their_key_package: &CombinerKeyPackage,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let aad = envelope_framing_aad();
    let sealed = hpke_seal_to_key_package_ref(their_key_package, plaintext, None, Some(&aad))?;
    frame_hpke_blob(&sealed)
}

/// Seal a §A.1 establishment envelope for the invitation channel: compose the four optional
/// sections behind the inner `ESTABLISHMENT_VECTOR_TAG` and HPKE-seal them to the peer's
/// published KP′ (PQ half). Produced by `initiate` and by every pre-establishment `encrypt`
/// (which staples the current app message); the counterpart is
/// `TwoMlsPqInvitation::open_initial`.
///
/// Either/or rule (frame-size dedup): a host `app_payload` must be establishment-
/// self-sufficient (it carries the welcome, the classical return key package, and the
/// bootstrap KP commitment inside), so when one is present the bare
/// `welcome`/`return_key_package` sections are omitted by the composer — the caller
/// passes exactly one of the two shapes. All consequential state
/// keys off the signed, JOINED welcome (the invitation's `processed` ledger); sections
/// outside `app_payload` are unauthenticated routing/establishment hints. In particular
/// NEITHER shape carries the bootstrap-KP commitment on this channel: the self-sufficient
/// `app_payload` embeds it inside its own signed envelope, and the bare shape relies on the
/// host to deliver it out-of-band as the `bootstrap_kp_commitment` argument to
/// `receive`/`accept`. An unauthenticated envelope section would be the wrong home for a
/// value `pq_bootstrap_respond` anchors ML-KEM key material to.
///
/// Framing — HPKE plaintext: `[ESTABLISHMENT_VECTOR_TAG]` then four u32-LE length-prefixed
/// sections `[app_payload][welcome][return_key_package][stapled_message]`, empty = absent, no
/// trailing bytes. The leading tag is what tells this apart from the parallel bootstrap-KP
/// frame (`[0x13][KP′]`) once both are HPKE-opened — the two ride identical raw blobs
/// (`seal_hpke_blob`) with no outer distinguisher.
pub(crate) fn seal_initial_envelope(
    their_key_package: &CombinerKeyPackage,
    app_payload: Option<&[u8]>,
    welcome: Option<&[u8]>,
    return_key_package: Option<&[u8]>,
    stapled_message: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let sections = [app_payload, welcome, return_key_package, stapled_message];
    let mut plaintext = Vec::with_capacity(
        1 + sections
            .iter()
            .map(|s| 4 + s.map_or(0, <[u8]>::len))
            .sum::<usize>(),
    );
    plaintext.push(ESTABLISHMENT_VECTOR_TAG);
    for section in sections {
        let bytes = section.unwrap_or(&[]);
        plaintext.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        plaintext.extend_from_slice(bytes);
    }
    seal_hpke_blob(their_key_package, &plaintext)
}

/// Dispatch an HPKE-opened §A.1 plaintext on its inner authenticated leading tag — the
/// attacker-facing decoder shared by `open_initial` and any host that HPKE-opens the envelope
/// itself (`hpke_open`). `ESTABLISHMENT_VECTOR_TAG` (0x07) → the four optional establishment
/// sections (see [`InitialFrame`]); `PQ_BOOTSTRAP_KP_TAG` (0x13) → the parallel bootstrap-KP
/// frame, returned VERBATIM (`[0x13][KP′]`, the exact bytes `pq_bootstrap_respond` consumes).
/// Any other leading byte is `Mls`.
///
/// For a replay-stable token, a host keys off the establishment vector's stable prefix:
/// `app_payload` when present, else `welcome` — the two sections identical across an
/// initiator's re-sealed/re-stapled envelopes (the bootstrap-KP frame is itself stable
/// per-round, but the fresh HPKE outer makes every emitted blob distinct). Rejects
/// truncation, trailing bytes, and an establishment vector carrying NOTHING (no `app_payload`
/// and no `welcome`).
pub fn decode_initial_plaintext(plaintext: Vec<u8>) -> Result<OpenedInitial> {
    let (&tag, body) = plaintext.split_first().ok_or(TwoMlsPqError::Mls)?;
    match tag {
        ESTABLISHMENT_VECTOR_TAG => {
            let mut rest = body;
            let mut sections: [Option<Vec<u8>>; 4] = [const { None }; 4];
            for slot in sections.iter_mut() {
                let bytes = take_bytes(&mut rest).ok_or(TwoMlsPqError::Mls)?;
                *slot = (!bytes.is_empty()).then_some(bytes);
            }
            if !rest.is_empty() {
                return Err(TwoMlsPqError::Mls);
            }
            let [app_payload, welcome, return_key_package, stapled_message] = sections;
            if app_payload.is_none() && welcome.is_none() {
                return Err(TwoMlsPqError::Mls);
            }
            Ok(OpenedInitial::Establishment {
                frame: InitialFrame {
                    app_payload,
                    welcome,
                    return_key_package,
                    stapled_message,
                },
            })
        }
        crate::session::frames::PQ_BOOTSTRAP_KP_TAG => {
            Ok(OpenedInitial::BootstrapKp { frame: plaintext })
        }
        _ => Err(TwoMlsPqError::Mls),
    }
}

/// The §A.1 envelope's HPKE AAD (contract 22): `[framing version (1)][classical u16 BE]
/// [pq u16 BE]` — the declared suite's envelope framing, **derived locally on both sides
/// and never transmitted** (RFC 9180 `aad` is a seal/open input, not part of the
/// ciphertext; only byte-equality matters). Binding it means a peer whose declared suite
/// pair or framing version differs fails the AEAD tag (`DecryptionFailed`) — downgrade
/// binding of the WHOLE pair, classical half included, at zero wire bytes. Exported so a
/// host driving the split path (`hpke_open` + `decode_initial_plaintext`) supplies the
/// same bytes without hardcoding them — the `pq_frame_kind` convention; `open_initial`
/// derives it internally.
pub fn envelope_framing_aad() -> Vec<u8> {
    crate::suite::framing_aad(crate::suite::TwoMlsSuite::CURRENT).to_vec()
}

/// HPKE-seal `plaintext` to a published combiner key package's **PQ half** init key (spec
/// §A.1: the envelope is sealed to the PQ EK in KP′, under the PQ suite) — the sender side
/// of the initial routing-header pattern; the holder of the key package's invitation opens
/// it with `TwoMlsPqInvitation::hpke_open`. `info` defaults to the key package's credential
/// (the recipient's ClientId), matching `hpke_open`'s default. A §A.1 envelope seal passes
/// [`envelope_framing_aad`] as `aad` (the crate's own seal paths do so via
/// `seal_hpke_blob`); the parameter stays open for non-envelope uses.
pub fn hpke_seal_to_key_package(
    key_package: CombinerKeyPackage,
    plaintext: Vec<u8>,
    info: Option<Vec<u8>>,
    aad: Option<Vec<u8>>,
) -> Result<HpkeSealed> {
    hpke_seal_to_key_package_ref(&key_package, &plaintext, info.as_deref(), aad.as_deref())
}

/// Borrowed-parameter body of [`hpke_seal_to_key_package`] — the owned-value signature is a
/// uniffi boundary requirement, but the in-crate per-send paths (`seal_hpke_blob`) must not
/// pay a `CombinerKeyPackage` clone and a plaintext copy per call to satisfy it.
fn hpke_seal_to_key_package_ref(
    key_package: &CombinerKeyPackage,
    plaintext: &[u8],
    info: Option<&[u8]>,
    aad: Option<&[u8]>,
) -> Result<HpkeSealed> {
    let kp = mls_rs::MlsMessage::from_bytes(&key_package.pq)
        .map_err(|_| TwoMlsPqError::InvalidKeyPackage)?
        .into_key_package()
        .ok_or(TwoMlsPqError::InvalidKeyPackage)?;

    let info = match info {
        Some(info) => info.to_vec(),
        None => kp
            .signing_identity()
            .credential
            .as_basic()
            .ok_or(TwoMlsPqError::InvalidKeyPackage)?
            .identifier
            .clone(),
    };

    use mls_rs::CipherSuiteProvider;
    let cs = crate::providers::pq_envelope_suite()?;
    let sealed = cs
        .hpke_seal(&kp.hpke_init_key, &info, aad, plaintext)
        .map_err(|_| TwoMlsPqError::Mls)?;
    Ok(HpkeSealed {
        kem_output: sealed.kem_output,
        ciphertext: sealed.ciphertext,
    })
}

/// Frame an HPKE seal as the raw §A.1 envelope blob `[u32-LE kem_output_len][kem_output]
/// [ciphertext]` — the single writer of the outer framing `open_initial` parses. Split from
/// [`seal_hpke_blob`] so a test forcing a non-standard seal (e.g. the contract-22
/// `aad = None` compat cut) frames through the same code instead of a hand copy.
pub(crate) fn frame_hpke_blob(sealed: &HpkeSealed) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4 + sealed.kem_output.len() + sealed.ciphertext.len());
    out.extend_from_slice(&(sealed.kem_output.len() as u32).to_le_bytes());
    out.extend_from_slice(&sealed.kem_output);
    out.extend_from_slice(&sealed.ciphertext);
    Ok(out)
}

/// Validate a peer's combiner key package against the session's fixed cipher-suite pair. The
/// observed `(classical, pq)` suites must equal `expected` exactly — which, since MLS suites are
/// monolithic, also fixes the KEM/AEAD/hash and signature scheme. A peer whose both halves are
/// classical (no PQ protection at all) keeps the specific `PqNotAvailable` diagnostic; any other
/// mismatch is `CipherSuiteMismatch`.
pub(crate) fn validate_combiner_kp(
    expected: apq::ApqCipherSuite,
    their_kp: &CombinerKeyPackage,
) -> Result<()> {
    let parsed = parse_combiner_key_package(their_kp.clone())?;
    // Compare the observed suite values directly against the session's pinned pair (rather than
    // constructing a checked `ApqCipherSuite`, which would reject an incoherent peer pair before
    // we can pick the right diagnostic).
    let classical = mls_rs::CipherSuite::new(parsed.classical_suite.value());
    let pq = mls_rs::CipherSuite::new(parsed.pq_suite.value());
    if classical == expected.classical && pq == expected.pq {
        return Ok(());
    }
    // Neither half is the post-quantum suite → the peer offers no PQ protection at all (any
    // classical suite, not just 0x0003) — the specific PqNotAvailable diagnostic.
    if !parsed.classical_suite.is_combiner_pq() && !parsed.pq_suite.is_combiner_pq() {
        return Err(TwoMlsPqError::PqNotAvailable);
    }
    Err(TwoMlsPqError::CipherSuiteMismatch)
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
    /// The foreign persistence hook this invitation pushes to after every state-advancing
    /// mutation (see [`crate::ArchiveSink`]). `None` opts out (tests, benches). Not part of
    /// the archive — it is live plumbing supplied at construction via `install_sink`.
    sink: Option<Arc<dyn crate::ArchiveSink>>,
}

/// A checkpoint ready to push once the caller has dropped the lock: `(sink, seq, bytes)`.
type PendingCheckpointPush = (Arc<dyn crate::ArchiveSink>, u64, Vec<u8>);

impl InvitationInner {
    /// Encode this invitation's persisted form (everything but the live `sink`).
    fn encode(&self) -> Result<Vec<u8>> {
        encode_archive(
            &self.invitation,
            &self.consumed,
            &self.spawned,
            &self.processed,
            &self.bootstrap_commitments,
            self.state_seq,
        )
    }

    /// Bump `state_seq` and, if a sink is installed, encode a fresh checkpoint UNDER the
    /// caller's lock — returning `(sink, seq, bytes)` for the caller to `persist` once the
    /// guard is dropped (encode inside the lock, push outside, mirroring the session).
    /// `Ok(None)` when there is no sink or the counter saturated (unreachable in practice); the
    /// bump still lands so `state_seq` counts mutations whether or not a sink is attached. An
    /// encode-after-mutation failure is SURFACED (`Err`) — mirroring the session's
    /// `mutate_and_persist` — so the caller reports it rather than silently returning a session
    /// whose state was mutated but never persisted.
    fn bump_and_encode(&mut self) -> Result<Option<PendingCheckpointPush>> {
        let Some(next) = self.state_seq.checked_add(1) else {
            return Ok(None);
        };
        self.state_seq = next;
        let Some(sink) = self.sink.clone() else {
            return Ok(None);
        };
        let bytes = self.encode()?;
        Ok(Some((sink, next, bytes)))
    }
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
    /// Materialise a live invitation from its serialised bytes — the output of
    /// `TwoMlsPqPrincipal.generateInvitation` on first use, or a pushed checkpoint blob on
    /// restore. Named `restore`, not `new`: the state lives in the bytes and this mints none of
    /// it (mirrors the session's `restore`).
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
                // Attached post-construction via `install_sink` (same as the session's
                // restore path); a fresh invitation starts with no persistence hook.
                sink: None,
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
    /// this inherits the `ArchiveSink` contract, where the host is responsible for
    /// encrypting any persisted form. The signature PUBLIC keys are derived here from the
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
    /// Attach the persistence hook (see [`crate::ArchiveSink`]) this invitation pushes to
    /// after every state-advancing mutation, and immediately push a baseline `Checkpoint` at
    /// the current `state_seq` so the sink starts from a complete snapshot. Call once, right
    /// after construction and before use — mutations made before installing are not pushed (a
    /// fresh invitation has none; a restored one re-baselines here). Installing does not
    /// itself advance `state_seq`. The invitation is monolithic (no ML-KEM ratchet trees to
    /// split off), so it only ever pushes `Checkpoint`.
    pub fn install_sink(&self, sink: Arc<dyn crate::ArchiveSink>) -> Result<()> {
        let mut inner = self.lock();
        // Install exactly once (see `TwoMlsPqSession::install_sink`): a second call would
        // silently orphan the first sink, so reject it.
        if inner.sink.is_some() {
            return Err(TwoMlsPqError::SinkAlreadyInstalled);
        }
        inner.sink = Some(Arc::clone(&sink));
        let seq = inner.state_seq;
        let bytes = inner.encode()?;
        drop(inner);
        sink.persist(seq, crate::BlobKind::Checkpoint, bytes);
        Ok(())
    }

    /// The current per-invitation mutation counter (bumped once per successful `receive`),
    /// which stamps each pushed blob and feeds the app's `depends_on_seq` transmit gate.
    pub fn state_seq(&self) -> u64 {
        self.lock().state_seq
    }

    /// The principal's ClientId.
    pub fn client_id(&self) -> ClientId {
        ClientId {
            bytes: self.lock().invitation.client_id.clone(),
        }
    }

    /// The published (public) combiner key package to hand to a remote initiator. Still
    /// available after a single-use invitation is spent (the published key package is public);
    /// only the private material is dropped on consume.
    pub fn combiner_key_package(&self) -> CombinerKeyPackage {
        let inner = self.lock();
        CombinerKeyPackage {
            classical: inner.invitation.classical_public.clone(),
            pq: inner.invitation.pq_public.clone(),
        }
    }

    /// Receive a remote initiator's APQWelcome and establish the session using this
    /// invitation's captured key package. Rejects a second welcome from the same remote
    /// (`DuplicateWelcome`); a single-use invitation whose key package has already been
    /// consumed rejects every further welcome, from any remote (`InvitationSpent`).
    ///
    /// `spawn_token` is an opaque, caller-chosen, replay-stable identifier for the
    /// initial frame this welcome arrived in (the Swift adapter passes the app's
    /// combined-welcome digest; this library never interprets it). On success it keys
    /// the forward table: a replayed frame decodes to the same token, `forward_group_id`
    /// resolves it to the spawned session, and `TwoMlsPqSession::forwarded`
    /// acknowledges it there.
    ///
    /// `new_client_id` is an optional dedicated per-session principal: when `Some`, the
    /// spawned session's send group is created under a freshly-minted principal carrying
    /// that ClientId (signing keys are session-owned, minted internally), so the initiator
    /// sees the dedicated principal from the very first frame and no rotation commit is
    /// needed (born-dedicated). The receive-group
    /// join still uses this invitation's identity — the welcome was addressed to its key
    /// package. `None` keeps the session under the invitation identity.
    ///
    /// `their_classical_key_package` is the initiator's CLASSICAL return key package —
    /// a bare MLS KeyPackage message, not a combiner blob (§A.1: the send group this
    /// call creates starts classical-only, so classical is all it needs; the
    /// initiator's PQ key package arrives later, in the A.3 side-band).
    /// `bootstrap_kp_commitment` is `H(initiator's PQ keyPackage)` from the SIGNED
    /// establishment payload: `pq_bootstrap_respond` refuses to stand up the PQ half
    /// around a KP′ that hashes to anything else (`BootstrapKpMismatch`), anchoring the
    /// ML-KEM key material to the establishment signature. Exactly 32 bytes (SHA-256) —
    /// any other length is rejected up front, since it could never match.
    ///
    /// `expected_remote` is the identity the caller already expects this welcome to come
    /// from (the app validated it from the decrypted initial frame). When `Some`, a key
    /// package naming anyone else is rejected as `RemoteIdentityMismatch` — before any
    /// invitation state is claimed, so the invitation stays fully reusable. `None` skips
    /// the check (the welcome-creator ≡ key-package binding below still applies).
    ///
    /// `expected_app_binding` is the app-state binding this welcome must carry — the
    /// opaque bytes the initiator welded into its send group's GroupContext (see
    /// `TwoMlsPqSession::initiate`; a DIGEST of the app's immutable relationship
    /// identity, which this library never interprets). The check is an exact, symmetric
    /// match: `Some` requires the joined group's `AppBinding` extension to be byte-equal
    /// (absent or different — a stripped, downgraded, or wrong-relationship welcome — is
    /// `AppBindingMismatch`); `None` requires the welcome to carry none (a binding the
    /// caller did not state is rejected, never silently accepted — pass the binding you
    /// can verify). Unlike `expected_remote` this necessarily verifies after the join
    /// (GroupContext rides the encrypted welcome), but still BEFORE any invitation state
    /// is claimed: a rejected welcome consumes nothing, and the invitation stays fully
    /// usable for the genuine one. On success the spawned session's send group carries
    /// the same binding back to the initiator. An EMPTY expectation is rejected up
    /// front — empty is reserved (no group can carry an empty binding; `None` is the
    /// unbound state), so it could never match.
    //
    // Flat by design: this is the uniffi FFI surface, where a parameter struct would
    // trade one long-but-documented signature for an extra exported record type. Same
    // ruling as `build_session`.
    #[allow(clippy::too_many_arguments)]
    pub fn receive(
        &self,
        welcome: Vec<u8>,
        their_classical_key_package: Vec<u8>,
        bootstrap_kp_commitment: Vec<u8>,
        spawn_token: Vec<u8>,
        new_client_id: Option<Vec<u8>>,
        expected_remote: Option<Vec<u8>>,
        expected_app_binding: Option<Vec<u8>>,
    ) -> Result<Arc<TwoMlsPqSession>> {
        // --- Lock-free validations: pure, side-effect-free, so a rejection here touches
        // nothing and needs no lock. ---
        //
        // Empty ids are reserved (no leaf credential carries one, so no rotation
        // commit could ever announce it) — reject rather than mint an unannounceable
        // principal.
        if new_client_id.as_deref().is_some_and(<[u8]>::is_empty) {
            return Err(TwoMlsPqError::InvalidClientId);
        }
        // Empty bindings are likewise reserved (`AppBindingMismatch` documents the rule):
        // no group can carry one, so an empty expectation is unsatisfiable — reject it
        // here, lock-free, rather than let it surface as a confusing post-join mismatch.
        if expected_app_binding
            .as_deref()
            .is_some_and(<[u8]>::is_empty)
        {
            return Err(TwoMlsPqError::AppBindingMismatch);
        }
        // Parse the classical key package for its identity; compare it against the
        // caller's expectation for the early rejection. (`accept_with` re-validates the
        // suite and binds the welcome's creator leaf to this same identity.)
        let their_id = parse_mls_key_package(their_classical_key_package.clone())?.client_id;
        if expected_remote.is_some_and(|expected| expected != their_id.bytes) {
            return Err(TwoMlsPqError::RemoteIdentityMismatch);
        }
        // The credential-differ rule (contract 26): everything born-dedicated — the
        // delegation requirement, the peer's verification pause — keys off the creator
        // leaf DIFFERING from the invitation identity, not the parameter shape. An id
        // equal to the invitation identity therefore degenerates to the nil topology
        // outright: minting a second principal under the same id would seed a
        // two-element self-succession in the AS core and change nothing the peer can
        // observe. (A brief lock just to read the immutable invitation id; the
        // validation section proper stays lock-free.)
        let invitation_id = self.lock().invitation.client_id.clone();
        let session_client = new_client_id
            .filter(|id| *id != invitation_id)
            .map(TwoMlsPqPrincipal::new)
            .transpose()?;
        let welcome_digest = crate::sha256(&welcome);
        // Retain the commitment for the routing table below — `accept_with` moves the parameter,
        // and it is the exact key a bootstrap-KP envelope self-routes on (`bootstrap_kp_group_id`
        // hashes the framed KP′ to this same value).
        let bootstrap_commitment = bootstrap_kp_commitment.clone();

        // --- One critical section: every check, the join, and the commit run under a single
        // lock acquisition. Crucially, none of the invitation's fields are mutated until the
        // commit point below, so any early return (a rejected check or a failed establishment)
        // drops the guard with the state exactly as it was — this is what replaces the old
        // claim/reserve-then-rollback dance. `accept_with` does not touch this invitation, so
        // running it under the lock is safe. ---
        let mut inner = self.lock();

        // Content-keyed idempotency: a welcome these exact bytes already spawned a session from
        // is a re-delivery, not a fresh invite — the caller resolves it via
        // `processed_welcome_group_id` and routes to the owning session.
        if inner.processed.contains_key(&welcome_digest) {
            return Err(TwoMlsPqError::DuplicateWelcome);
        }
        // Single-use gate: a spent single-use invitation has dropped its captured key-package
        // material, so it rejects every further welcome from any remote.
        if inner.invitation.classical_kpd.is_none() {
            return Err(TwoMlsPqError::InvitationSpent);
        }
        // Per-remote at-most-once guard (a replay from an already-established remote).
        if inner.consumed.contains(&their_id.bytes) {
            return Err(TwoMlsPqError::DuplicateWelcome);
        }

        // Build the stateless client from the still-present captured material and establish the
        // session. Both fallible steps happen before any mutation, so a failure here returns
        // without having claimed or reserved anything.
        let session =
            TwoMlsPqPrincipal::from_combiner_invitation(&inner.invitation).and_then(|client| {
                // R1: the spawn token is set inside `accept_with` before the birth checkpoint,
                // so it rides the persisted birth state (the old post-construction setter
                // would miss it).
                TwoMlsPqSession::accept_with(
                    client,
                    session_client,
                    welcome,
                    their_classical_key_package,
                    bootstrap_kp_commitment,
                    Some(spawn_token.clone()),
                    expected_app_binding,
                )
            })?;
        // The acceptor always has a receive group straight out of `accept`; its absence is a
        // library invariant violation. Resolved before the commit so this too is a clean
        // early return.
        let gid = session.receive_group_id().ok_or(TwoMlsPqError::Mls)?;

        // --- Commit point: all fallible work is done. From here nothing can fail out, so the
        // mutations below are the only writes and they are all-or-nothing. ---
        inner.consumed.insert(their_id.bytes);
        inner
            .spawned
            .insert(spawn_token, gid.classical.bytes.clone());
        inner
            .bootstrap_commitments
            .insert(bootstrap_commitment, gid.classical.bytes.clone());
        inner.processed.insert(welcome_digest, gid.classical.bytes);
        // Single-use consume: drop the captured material so a later `receive` sees it spent. A
        // last-resort invitation retains it for reuse.
        if !inner.invitation.last_resort {
            inner.invitation.classical_kpd = None;
            inner.invitation.pq_kpd = None;
        }

        // A successful receive advanced state: bump the counter and (if a sink is installed)
        // encode the checkpoint under the lock, then push it once the guard is dropped. A
        // failed receive never reaches here, so it pushes nothing; a failed encode surfaces as
        // `Err` (state was mutated but not persisted — the caller must not treat it as durable).
        let push = inner.bump_and_encode()?;
        drop(inner);
        if let Some((sink, seq, bytes)) = push {
            sink.persist(seq, crate::BlobKind::Checkpoint, bytes);
        }
        Ok(session)
    }

    /// Resolve an initial frame's spawn token against the forward table: `Some` names
    /// the receive group (classical, message-half id) of the session this invitation
    /// already spawned from an identical frame (route the payload there — see
    /// `TwoMlsPqSession::forwarded`), `None` means the frame is fresh and should
    /// proceed through app validation to `receive`.
    pub fn forward_group_id(&self, spawn_token: Vec<u8>) -> Option<MlsGroupId> {
        self.lock()
            .spawned
            .get(&spawn_token)
            .map(|classical| MlsGroupId {
                bytes: classical.clone(),
            })
    }

    /// Resolve a welcome against the processed-welcome ledger: `Some` names the receive
    /// group (classical, message-half id) of the session this invitation already spawned
    /// from these exact welcome bytes — a re-delivery, to be routed to the owning session
    /// rather than passed to `receive` (which would reject it as `DuplicateWelcome`).
    /// `None` means the welcome is fresh. The content-keyed counterpart of
    /// `forward_group_id`: this one needs no host token convention, only the bytes.
    pub fn processed_welcome_group_id(&self, welcome: Vec<u8>) -> Option<MlsGroupId> {
        self.lock()
            .processed
            .get(&crate::sha256(&welcome))
            .map(|classical| MlsGroupId {
                bytes: classical.clone(),
            })
    }

    /// Resolve a §A.1 bootstrap-KP frame against the bootstrap-commitment table: `Some` names the
    /// receive group (classical, message-half id) of the session that owes A.3 for this exact KP′
    /// — route the frame to that session's `pq_bootstrap_respond`. `None` means no spawned session
    /// ever pinned this KP′ (unknown or garbage — discard). Note the table is NOT pruned on A.3
    /// completion (the invitation cannot observe session state), so a KP′ whose session already
    /// answered still resolves here; the duplicate is a benign no-op at `pq_bootstrap_respond`
    /// (`DuplicateSideBand`), not a `None`. Lets a KP′ delivered as a bootstrap envelope
    /// (contract 21, no session id of its own) self-route without a rendezvous side-band. `frame`
    /// is the verbatim `[0x13][KP′]`; the hash is taken over the untagged KP — the SAME preimage
    /// the acceptor pinned at `receive` and `pq_bootstrap_respond` re-checks, so a frame that
    /// resolves here can never `BootstrapKpMismatch` there. Content-keyed counterpart of
    /// `forward_group_id`/`processed_welcome_group_id`.
    pub fn bootstrap_kp_group_id(&self, kp_frame: Vec<u8>) -> Option<MlsGroupId> {
        let (&tag, kp) = kp_frame.split_first()?;
        if tag != crate::session::frames::PQ_BOOTSTRAP_KP_TAG {
            return None;
        }
        self.lock()
            .bootstrap_commitments
            .get(&crate::sha256(kp))
            .map(|classical| MlsGroupId {
                bytes: classical.clone(),
            })
    }

    /// HPKE-decrypt data sealed to this invitation's **PQ half** key package init key (spec
    /// §A.1; counterpart of `hpke_seal_to_key_package`) — the initial routing-header pattern
    /// inherited from classical TwoMLS, which sealed to its classical init key. `info`
    /// defaults to the ClientId; `kem_output` and `ciphertext` are the two components of the
    /// HPKE ciphertext (kept separate so this stays agnostic to any outer wire framing).
    /// Opening a §A.1 envelope blob requires `aad = envelope_framing_aad()` (contract 22 —
    /// the suite binding `open_initial` derives internally; without it the tag fails).
    /// Fails with `InvitationSpent` once a single-use invitation has been consumed — its
    /// captured PQ key-package material, and thus the init key this opens with, is then gone.
    pub fn hpke_open(
        &self,
        kem_output: Vec<u8>,
        ciphertext: Vec<u8>,
        info: Option<Vec<u8>>,
        aad: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        use mls_rs::crypto::HpkeCiphertext;
        use mls_rs::CipherSuiteProvider;

        let inner = self.lock();
        let invitation = &inner.invitation;

        // Public init key: published in the PQ key package (spec A.1: the envelope is
        // sealed to the PQ EK in KP'). Matching secret: the invitation's captured PQ
        // KeyPackageData — absent once a single-use invitation has been consumed.
        let key_package = mls_rs::MlsMessage::from_bytes(&invitation.pq_public)
            .map_err(|_| TwoMlsPqError::InvalidKeyPackage)?
            .into_key_package()
            .ok_or(TwoMlsPqError::InvalidKeyPackage)?;
        let public = key_package.hpke_init_key;
        let pq_kpd = invitation
            .pq_kpd
            .as_ref()
            .ok_or(TwoMlsPqError::InvitationSpent)?;
        let secret = &pq_kpd.1.init_key;

        let cs = crate::providers::pq_envelope_suite()?;

        let info = info.unwrap_or_else(|| invitation.client_id.clone());
        let ciphertext = HpkeCiphertext {
            kem_output,
            ciphertext,
        };
        let plaintext = cs
            .hpke_open(&ciphertext, secret, &public, &info, aad.as_deref())
            .map_err(|_| TwoMlsPqError::DecryptionFailed)?;
        Ok(plaintext.to_vec())
    }

    /// Open a §A.1 envelope blob (produced by `initiate`, by every pre-establishment
    /// `encrypt`, or by `pq_bootstrap_envelope`), dispatching on the inner authenticated
    /// leading tag into [`OpenedInitial`]. Decrypt-only and **state-free** — it does NOT
    /// consume a single-use invitation's key package (consumption happens in `receive`), so a
    /// host can open a frame to validate it before deciding to join, and re-opens are
    /// harmless. Fails `InvitationSpent` once a single-use invitation is consumed (its KP′
    /// material, and thus the opener, is gone); `DecryptionFailed`/`Mls` on a malformed or
    /// wrong-key blob. The counterpart is the free function `seal_hpke_blob`
    /// (via `seal_initial_envelope` / `pq_bootstrap_envelope`).
    ///
    /// The blob carries NO outer tag (`[u32-LE kem_len][kem_output][ciphertext]`); the host
    /// already knows to open it because it arrived on the invitation channel. Which §A.1 frame
    /// it is — establishment vector or parallel bootstrap KP — is decided only after
    /// HPKE-open, by the plaintext's leading byte.
    ///
    /// Every envelope from one initiator is freshly HPKE-sealed (different outer bytes)
    /// and — pre-establishment — may staple a different app message, so a replay-stable
    /// token must be computed over the decrypted STABLE PREFIX: the `app_payload`
    /// section when present, else the `welcome` section (see `decode_initial_plaintext`).
    pub fn open_initial(&self, blob: Vec<u8>) -> Result<OpenedInitial> {
        // The blob is `[u32-LE kem_len][kem_output][ciphertext]` — no outer tag (contract 21).
        // HPKE-open under the locally-derived envelope-framing AAD (contract 22: the declared
        // suite's bytes, never transmitted — a peer declaring a different suite or framing
        // version fails the tag as `DecryptionFailed`), then dispatch on the plaintext's
        // inner leading tag.
        let mut rest = blob.as_slice();
        let kem_output = take_bytes(&mut rest).ok_or(TwoMlsPqError::Mls)?;
        let ciphertext = rest.to_vec();
        let plaintext =
            self.hpke_open(kem_output, ciphertext, None, Some(envelope_framing_aad()))?;
        decode_initial_plaintext(plaintext)
    }
}

impl TwoMlsPqInvitation {
    /// Serialise the invitation as one blob — the legacy pull path, NOT on the FFI surface
    /// (push persistence via `ArchiveSink` + `install_sink` replaced it). Kept `pub` for
    /// in-crate tests only.
    pub fn archive(&self) -> Result<Vec<u8>> {
        self.lock().encode()
    }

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
        let published = invitation.combiner_key_package();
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
