use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use mls_rs::MlsMessage;

use apq::authentication::AuthCoreHandle;
use apq::APQ_TAG;

use crate::key_package_store::CombinerGroup;

use crate::{
    key_packages::{CombinerKeyPackage, TwoMlsPqPrincipal},
    Archive, CombinerGroupId, MlsGroupId, Result, TwoMlsPqError,
};

use zeroize::Zeroizing;

use crate::providers;

/// A PQ commit that has landed, waiting for the classical commit that binds its entropy into
/// the classical half.
///
/// The two epochs are RESERVATIONS. They were computed as `current + 1` of each half before
/// the PQ commit, they ride both commits as the -02 `AppDataUpdate`, and they are checked
/// twice by the receiver: pre-apply per half against `context.epoch + 1` (`apq::rules`), and
/// post-apply across halves against both groups' actual epochs (`apply_bind`). Nothing here
/// makes them true — the two rules on `SessionInner::owed_bind` do. `discharge_owed_bind`
/// re-checks both against the live groups rather than trusting them, because the cost of
/// being wrong is a bind the peer rejects with the PQ leaf already spent, which no retry
/// can rebuild.
struct OwedBind {
    /// The applied PQ commit's bytes, verbatim, for the bind frame's first section. Public —
    /// this is a commit message, not key material.
    pq_commit: Vec<u8>,
    /// The classical epoch this bind's commit must land on.
    t_epoch: u64,
    /// The PQ epoch the landed commit produced, and which `apq_psk` must be exported from.
    pq_epoch: u64,
}

struct SessionInner {
    client: Arc<TwoMlsPqPrincipal>,
    send_group: Option<CombinerGroup>,
    recv_group: Option<CombinerGroup>,
    pending_proposal_hash: Option<Vec<u8>>,
    /// The staple every outbound message frame carries: the send group's latest classical
    /// commit (ratchet, rotation, or A.4 bind), or — until the first commit exists — the
    /// send group's own APQWelcome. Never empty once the send group exists; re-sent on
    /// every frame so any single received frame heals the peer up to our current epoch.
    current_staple: Vec<u8>,
    /// Upd(self) proposal for the peer's send group, stapled onto the next outbound
    /// frame, with the identity it proposes (the credential its new leaf carries):
    /// `(proposing, proposal bytes)`.
    pending_proposal_message: Option<(Vec<u8>, Vec<u8>)>,
    /// SHA-256 of the welcome our recv group was joined from (`None` until then). Welcomes
    /// are re-delivered as a matter of course (the peer re-staples until its first commit,
    /// plus optional standalone delivery), so processing keys off this record: a matching
    /// arrival is skipped idempotently, a *different* welcome on a live recv group is an
    /// error. The joined group id itself needs no separate record — it is live on
    /// `recv_group`.
    joined_welcome_digest: Option<Vec<u8>>,
    /// The peer's stapled Upd proposal awaiting app approval: `(digest, proposal bytes,
    /// proposing)` where `proposing` is the candidate credential the Upd's new leaf
    /// carries. It enters our send group's proposal cache only via `queue_proposal`.
    offered_proposal: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    /// The app-approved proposal awaiting our next commit: `(digest, proposing)`.
    /// The one app-approved peer proposal awaiting our next commit: `(digest,
    /// proposing, proposal bytes)`. Validated and **un-cached** at `queue_proposal`
    /// time (nothing lingers in the send group's cache), then re-applied to the send
    /// group at commit — so replacing the slot is a clean overwrite and only ever one
    /// Update is folded. Single occupancy, latest-wins, cleared on a recv-epoch advance.
    queued_proposal: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    /// In-flight rotation candidates, oldest → newest, admission-bounded at
    /// `CANDIDATE_WINDOW`. Frames in flight may each propose a different candidate and
    /// the peer's commit picks the winner, so a proposed candidate's principal is
    /// **never evicted** — it is retained until canonicalization prunes the whole set
    /// (dropping a still-committable candidate would strand the session: the peer could
    /// commit a credential whose signing key we no longer hold).
    staged_candidates: Vec<Arc<TwoMlsPqPrincipal>>,
    /// The session-canonical Authentication Service state (both parties' credential
    /// sequences). Every client this session drives resolves to it via its rebindable
    /// `AuthView` — the auth analogue of `track_psk_stores`.
    auth_core: AuthCoreHandle,
    pq_inflight: Option<PqInflight>,
    /// Monotonic per-session mutation counter, bumped once per state-advancing FFI call
    /// (see `mutate_and_persist`). Serialized in the archive so it continues across a
    /// restore; stamps each pushed blob and feeds `depends_on_seq` on outbound frames. `u64`
    /// so it cannot overflow (2^64 mutations is unreachable — ~585k years at 1M/s); the bump
    /// is a `checked_add` that hard-errors rather than wrapping, since a wrap would corrupt
    /// the app's `durable >= depends_on` transmit gate.
    state_seq: u64,
    /// The round's outbound side-band frame, retained for re-send. Set by both roles
    /// (initiator `*_begin`, responder `*_respond`), REPLACED when this side produces the
    /// round's next side-band frame, and CLEARED when the peer's answer proves it landed:
    /// the initiator clears at its bind (the inbound CT / Welcome' / Commit' answered its
    /// begin frame), the responder at the staple arm (the stapled bind answered its
    /// reply). A round's closing bind parks NOTHING here — it travels the message path as
    /// the staple — so the slot is empty whenever no round is open.
    ///
    /// One slot serves all three flows because they are mutually exclusive: every A.3, A.4
    /// and A.5 entry point gates on `pq_inflight`, so only one round is ever open.
    pending_side_band: Option<Vec<u8>>,
    /// A PQ commit has landed and its classical partner is OWED — the APQ pair is
    /// half-committed. Set by `commit_pq_and_owe_bind` (A.3's and A.4's trigger), consumed
    /// by `discharge_owed_bind` on the next classical COMMIT.
    ///
    /// Holds public bytes and two integers, never key material: the `apq_psk` is exported at
    /// discharge, not here, precisely so nothing derived has to wait (or be archived) across
    /// a wait we do not bound.
    ///
    /// While this is `Some`, two rules hold, and they are what make the reserved epochs in
    /// `OwedBind` true rather than hopeful:
    ///   * no further PQ commit may land (A.3/A.4 bind and A.5's commits refuse) — a second
    ///     one would move `pq_epoch` out from under the reservation. `begin` is unaffected:
    ///     an EK or an `Upd'` commits nothing, so PQ may start its next step.
    ///   * the next classical commit MUST be this bind — a routine fold taking that epoch
    ///     would strand `t_epoch` one behind, and the peer would reject the bind pre-apply
    ///     with our PQ leaf already spent.
    owed_bind: Option<OwedBind>,
    /// Whose move the PQ side-band is: the initiator owes the A.3 bootstrap; thereafter
    /// completing an operation passes the turn to the peer.
    pq_turn_mine: bool,
    /// Set when applying a peer's bind staple failed AFTER the round's secret was consumed
    /// (`apply_bind` past its `take` of `pq_inflight`). The staple re-rides every frame and
    /// can never apply now, so every inbound frame carrying it fails before its app message
    /// — receiving is broken while sending still works. In-memory only (inbound processing
    /// persists on success, so this is never written to a blob), which is exactly why it
    /// heals on restore: reloading the last persisted state predates the failed take. Read
    /// by `pq_receive_broken`; a host decides how fatal that is (see
    /// [`TwoMlsPqError::BindApplyFailed`]).
    ///
    /// Its in-memory-ness is a CONSEQUENCE, not a free choice: it holds only because
    /// `process_incoming_with` persists on success only. A change to that rule silently
    /// turns the heal-on-restore property into a lie — contrast `pq_wedged`, which rides the
    /// archive precisely because its closures do not have that property.
    bind_apply_broken: bool,
    /// Which PQ round failed PAST ITS POINT OF NO RETURN (`past_no_return`), if one has.
    /// Refuses every PQ side-band door with [`TwoMlsPqError::BindTriggerFailed`] thereafter,
    /// so a wedged session says so instead of answering the retriable `SessionNotReady` — or,
    /// at the A.3 door, the `DuplicateSideBand` that reports a round which never closed as
    /// already done. Read by `pq_side_band_wedged`.
    ///
    /// ARCHIVED, and that is the whole difference from `bind_apply_broken` above. These
    /// triggers run inside `mutate_and_persist`, which pushes even on `Err` because their
    /// partial mutations are real — a spent application generation, a consumed exporter leaf
    /// and its watermark, an applied ML-KEM commit and the `owed_bind` reservation it made.
    /// The tear is therefore IN the blob, and a verdict that did not ride beside it would
    /// restore a session that reports healthy and deadlocks. Skipping the push instead would
    /// not help: it does not undo the mutation, it only delays capture, and the very next
    /// successful push encodes the torn state anyway.
    ///
    /// Which round it was does not change the recovery (re-establish) but is the only
    /// forensic record of which one-shot went, since the state left behind reads as healthy
    /// from every other angle.
    pq_wedged: Option<PqWedge>,
    /// Cross-party TwoMLS-PSKs of OUR send group's recent epochs, owned by the session
    /// (destined for the session archive; the mls-rs secret stores are ephemeral plumbing,
    /// filled just-in-time by `inject_send_psks`). The peer binds the PSK of our send
    /// group's epoch *as they last observed it*, so a frame that crossed one of our
    /// commits can reference an epoch mls-rs can no longer export — the ledger keeps a
    /// window instead of re-deriving at the current epoch only. Each entry is
    /// `(send_classical_epoch, ExportedPsk)`: the epoch is the one-export-per-epoch guard
    /// (the -02 exporter tree consumes each component's leaf on first export), and the
    /// [`apq::ExportedPsk`] carries the component id, `psk_id` and value the peer's commit names.
    send_psk_ledger: VecDeque<(u64, apq::ExportedPsk)>,
    /// Attachment-CEK components (GER-1985) for OUR SEND group's recent classical epochs,
    /// keyed by that epoch. Exported lazily by `remember_attachment_component` at
    /// `export_attachment_cek_send` time, then reused for every further attachment in the
    /// same epoch: the exporter tree consumes the 0xFF03 leaf on first export, so the
    /// per-epoch component must be memoized exactly as the PSK ledger memoizes its own.
    /// Per-attachment CEKs are expanded from the component by `key_id`, so one export
    /// serves any number of attachments at that epoch.
    send_attachment_ledger: VecDeque<(u64, Zeroizing<Vec<u8>>)>,
    /// The same, for our RECV group — and the reason this side exists at all is subtler
    /// than the send side's. A frame is decrypted at the epoch it was SENT from, which
    /// mls-rs still retains after we have applied later commits; but `safe_export_secret`
    /// only ever exports at the group's CURRENT epoch. So a delayed frame's attachment
    /// would derive its CEK from the wrong epoch's component — silently, producing a key
    /// that fails only at SEAL-open as an opaque commitment mismatch, which the receive
    /// path is required to treat as retry-forever rather than a decodable failure.
    ///
    /// The fix is to capture the DEPARTING epoch's component just before an applied
    /// staple advances the recv group (the same "capture before committing past it" hook
    /// `remember_send_psk` uses), and to key derivation by the frame's own epoch. An entry
    /// is therefore written on the epoch-advance path, not on demand — by the time a
    /// delayed frame arrives, its epoch is no longer exportable.
    recv_attachment_ledger: VecDeque<(u64, Zeroizing<Vec<u8>>)>,
    /// The peer send-group (recv-group) classical epoch we last bound a cross-party
    /// TwoMLS-PSK from, or `None` if we never have (an initiator before its first full
    /// commit; the acceptor is seeded at establishment, which binds the peer's epoch 1).
    /// The cross-party injection is **event-driven**: a full commit re-injects only when the
    /// peer's send group has advanced past this watermark — i.e. there is new peer entropy to
    /// entangle with (a peer full commit or an A.4 bind, both of which advance the peer's
    /// classical epoch). Re-injecting an unchanged epoch would derive the identical
    /// `SafeExportSecret` leaf (consumed, and adding no entropy), so we skip it. Rides the
    /// archive so a restore does not re-bind an epoch already bound.
    last_cross_injected: Option<u64>,
    /// The highest epoch of OUR send group the peer has demonstrably APPLIED — the
    /// evidence-gating watermark (book: Protocol Flows, "Evidence-gating"). `None` until the
    /// peer's first frame.
    ///
    /// The peer builds its `Upd(self)` in its recv group, which IS our send group, so an offer
    /// that VALIDATES against our send group proves the peer reached the epoch we are sitting
    /// at. Set at receive off every frame's offer — evidence rides every frame, which is what
    /// keeps the license from deadlocking (a peer's cross-injected PSK proves the same thing
    /// but rides commits only; see the book's note) — but ONLY when the offer validates
    /// (`validate_offered_update`): the raw epoch field is unauthenticated, and trusting it
    /// would let a malicious peer splice a higher epoch and forge the license. A valid offer
    /// proves exactly our current send epoch, so that is what this is stamped to.
    ///
    /// What it licenses: a commit that does NOT fold an approved proposal (the discharge of an
    /// owed bind). A fold needs no separate check — it IS the evidence, folding a proposal
    /// `validate_offered_update` already accepted. Without the license a discharge could commit
    /// past a bind the peer has not applied, superseding the only staple its PQ half ever rides.
    ///
    /// Monotone, and never exceeds our own send epoch (it is stamped TO it, and the peer cannot
    /// have applied a commit we never made). Rides the archive — losing it would re-license a
    /// commit the evidence no longer supports.
    peer_applied_send_epoch: Option<u64>,
    /// The A.5 analogue of `last_cross_injected` for the recv-PQ mirror (the peer's
    /// send-PQ): the peer send-PQ epoch we last cross-injected during a PQ re-key. Two
    /// consecutive re-keys with no PQ commit from the peer in between leave this epoch
    /// unchanged, so the second re-key skips the redundant cross-injection.
    last_cross_injected_pq: Option<u64>,
    /// The send-PQ epoch we last pre-registered a cross-party PSK from (the send-PQ analogue
    /// of the classical `send_psk_ledger`). The A.5 pre-register runs on every apply, but our
    /// send-PQ only advances when we commit, so this guards against re-exporting an
    /// already-consumed leaf across re-keys.
    last_send_pq_exported: Option<u64>,
    /// Per-epoch listen addresses derived from the send group's classical half
    /// (`exportSecret("rendezvous", "TwoMLS", 32)` — the classical backend's convention).
    /// Exporters are only derivable at the current epoch, so each value is captured when
    /// its epoch is live: traffic posted at a prior epoch's address must still land.
    /// Keyed by classical epoch; the window follows mls-rs's own epoch retention (see
    /// `record_listen_rendezvous`) — current epoch + the prior epochs mls-rs retains.
    listen_rendezvous: BTreeMap<u64, Vec<u8>>,
    /// Header-encryption receive window: `header_key(send_group.classical)` per retained
    /// classical epoch of MY send group. The peer seals frames to me under my send group
    /// (their recv group) as they last applied it, so opening trial-decrypts over this
    /// window (a frame that crossed one of my commits opens with the older entry).
    /// Captured live-at-epoch in lockstep with `listen_rendezvous` and retained by the
    /// same rule, so a frame that can still be routed can still be opened. Session-owned,
    /// so it rides the archive.
    recv_header_keys: BTreeMap<u64, Vec<u8>>,
    /// The PQ side-band's header receive window: `header_key_pq(send_group.pq, e)` per
    /// recent `pq_epoch` of my own send-PQ group (the peer seals side-band frames under
    /// their recv-PQ, which is my send-PQ). Separate from `recv_header_keys` so the
    /// side-band's outer seal tracks the PQ ratchet's cadence rather than the async
    /// classical one. Keyed by `pq_epoch`; retained "keep newest `PQ_HEADER_WINDOW`" —
    /// session-owned, with no rendezvous or mls-rs coupling (PQ keeps no rendezvous).
    recv_header_keys_pq: BTreeMap<u64, Vec<u8>>,
    /// The opaque spawn token this acceptor session was created under (see
    /// `TwoMlsPqInvitation::receive`); `None` on initiator sessions. `forwarded`
    /// matches replayed initial frames against it. Opaque — this library never
    /// interprets the bytes. Must be serialized when `archive()` is implemented, or
    /// restored sessions stop acknowledging replayed initial frames.
    spawn_token: Option<Vec<u8>>,
    /// The peer's published combiner key package this session initiated toward —
    /// retained so every pre-establishment `encrypt` can HPKE-seal a fresh §A.1
    /// envelope to its KP′ (§A.1: the initiator keeps sending app messages, stapling
    /// the welcome, until the acceptor's return welcome arrives). `None` on acceptor
    /// sessions; cleared at the establishment cutover (`process_welcome`) — the
    /// envelope machinery is obsolete once the peer provably joined. Rides the archive
    /// so a session restored at birth (the app captures at reply) can still send first.
    initial_their_kp: Option<CombinerKeyPackage>,
    /// The host's app-layer welcome riding every pre-establishment envelope (see
    /// `set_initial_app_payload`): establishment-SELF-SUFFICIENT by contract (it
    /// carries the MLS welcome + return key package inside, e.g. a signed identity
    /// envelope), so composed envelopes omit the bare sections while it is set.
    /// Initiator-only; cleared at the establishment cutover; rides the archive.
    initial_app_payload: Option<Vec<u8>>,
    /// The initiator's CLASSICAL return key package (a bare MLS KeyPackage message) for
    /// the bare-section envelope shape (no `initial_app_payload` — hosts that deliver
    /// establishment material unwrapped; see `set_initial_return_key_package`). Classical
    /// only by design (§A.1): the acceptor's send group starts classical-only, and the
    /// initiator's PQ key package travels later, in the A.3 side-band, hash-bound to
    /// `bootstrap_kp`. Initiator-only; cleared at the establishment cutover; rides the
    /// archive.
    initial_return_kp: Option<Vec<u8>>,
    /// The pre-committed KP's PRIVATE half, session-owned: the signed commitment
    /// obligates this session to JOIN the Welcome' built around `bootstrap_kp`, so the
    /// secret lives here (riding the archive) rather than in the client's key-package
    /// store — a Phase 8 rotation swaps the client, and a store-homed secret would
    /// strand the round (KP′ sent and accepted, Welcome' unjoinable). Injected
    /// just-in-time into the CURRENT client's store by `pq_bootstrap_bind` immediately
    /// before the join (the `inject_send_psks` pattern: the mls-rs stores are ephemeral
    /// plumbing) and consumed on success. Initiator-only.
    ///
    /// TWIN-FIELD INVARIANT with `bootstrap_kp`: both are set together at `initiate`
    /// and both are `None` post-bind, but they do NOT clear together. `initiate` sets
    /// both; `pq_bootstrap_begin` (or the parallel `pq_bootstrap_envelope`) consumes the
    /// PUBLIC half while the secret persists — a session archived across the whole
    /// begin↔bind window rides with `bootstrap_kp = None` and this secret still `Some`.
    /// Only the bind clears the secret. So the enforceable direction is one-way:
    /// `bootstrap_kp.is_some()` ⇒ this is `Some` (the public bytes never outlive the
    /// private half). `session_from_wire` rejects a violating archive as `ArchiveInvalid`.
    ///
    /// Behind an `Arc` so the per-push archive encode shares this ~8 KB value by handle
    /// instead of deep-cloning it on every checkpoint/core push; the secret is never
    /// mutated in place, only replaced (`initiate`) or cleared (`pq_bootstrap_bind`), so
    /// sharing is sound. The inner `HpkeSecretKey`s stay `ZeroizeOnDrop`, wiping when the
    /// last handle drops at the bind-time clear.
    bootstrap_kp_secret: Option<Arc<crate::key_package_store::KeyPackageSecret>>,
    /// The acceptor's pinned `H(initiator's PQ keyPackage)`, threaded in from the signed
    /// establishment payload via `receive`/`accept`. `pq_bootstrap_respond` refuses to
    /// stand up BSG-PQ around a KP′ that hashes to anything else
    /// (`BootstrapKpMismatch`); when pinned, this check REPLACES the
    /// names-the-established-peer equality — it is strictly stronger (it pins the exact
    /// committed bytes, identity included), and unlike the live-principal equality it
    /// still admits the committed KP after a Phase 8 rotation (PQ leaves lag
    /// credentials by design; A.5 catches them up). Acceptor-only; rides the archive.
    expected_bootstrap_kp_commitment: Option<BootstrapKpCommitment>,
    /// Contract 26 (born-dedicated): this session's send group was created under a
    /// dedicated per-session principal whose credential differs from the invitation
    /// identity, so its establishment staple must carry the host's signed delegation
    /// before anything may emit. Set at `accept_with` when a dedicated
    /// `session_client` was supplied; never cleared. Rides the archive.
    requires_establishment_envelope: bool,
    /// The installed signed delegation blob (host-minted; opaque to this crate — the
    /// host's signatures inside it bind the welcome bytes). `None` until
    /// `install_establishment_envelope`; once installed, the establishment staple is
    /// the `ESTABLISHMENT_HANDOFF_TAG` framing of `[envelope][bare welcome]` and the
    /// emission gates open. Rides the archive.
    establishment_envelope: Option<Vec<u8>>,
}

/// The acceptor's pinned 32-byte SHA-256 commitment `H(initiator's PQ keyPackage)`.
/// Constructible only from exactly 32 bytes (`from_bytes`), so "we hold a commitment" and
/// "it is the right length" become the same fact and cannot drift — the length check moves
/// from the call sites into the type. The invitation-side `BootstrapCommitments` routing
/// map deliberately stays `Vec<u8>`-keyed: its keys are already either `sha256` outputs or
/// commitments this newtype validated upstream, so converting it would only churn the
/// invitation wire for no additional safety.
pub(in crate::session) struct BootstrapKpCommitment([u8; 32]);

impl BootstrapKpCommitment {
    /// Lift raw bytes into a commitment, or `None` if they are not exactly 32 bytes.
    pub(in crate::session) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    /// The raw 32 bytes, for re-serialization onto the archive wire.
    pub(in crate::session) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Ledger depth for `send_psk_ledger`: one entry per send-group epoch. The peer references
/// the epoch it last observed, so the window must cover every unilateral send-group commit
/// (queued-proposal ratchet, principal rotation, PQ bind) that can cross one in-flight peer
/// frame. That count is protocol-unbounded in principle — a host looping rotations while a
/// peer frame is in transit can outrun any fixed window and permanently desync the
/// direction (the failed frame is a commit, so there is no recovery) — but each entry is
/// one 32-byte secret, so we keep a generous window and rely on hosts not committing
/// unboundedly between peer frames.
const SEND_PSK_WINDOW: usize = 8;

/// Ledger depth for the attachment-CEK component ledgers (GER-1985), send and recv.
///
/// The recv side is what sets this: it must cover every epoch a still-undelivered
/// attachment-bearing frame could have been sent from, i.e. how far our recv group can
/// advance while one peer frame is in flight. That is the same protocol-unbounded quantity
/// `SEND_PSK_WINDOW` reasons about, and the same answer applies — a generous window over
/// 32-byte secrets, relying on hosts not committing unboundedly between frames. A miss is
/// not silent: `export_attachment_cek_recv` errors rather than deriving at the wrong epoch,
/// which the app surfaces as a retriable fetch failure (the message itself still decrypts).
const ATTACHMENT_LEDGER_WINDOW: usize = 8;

/// A TwoMLSPQ session holding two asymmetric Combiner send groups.
#[derive(uniffi::Object)]
pub struct TwoMlsPqSession {
    inner: Mutex<SessionInner>,
}

mod migration;

mod pq_ops;
use pq_ops::*;

mod archive;

impl SessionInner {
    /// Run `f` against the session-canonical AS core.
    fn with_auth<R>(&self, f: impl FnOnce(&mut apq::authentication::AuthCore) -> R) -> R {
        let mut core = self.auth_core.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut core)
    }
}

impl TwoMlsPqSession {
    /// Lock the session state, recovering from a poisoned mutex rather than propagating a panic.
    /// A poisoned lock means a prior holder panicked mid-update; we surface the inner state and let
    /// the export's own checks reject any half-applied state. Used everywhere so the lock policy
    /// is uniform and panic-free (the crate denies `unwrap`/`expect`/`panic`).
    fn lock(&self) -> std::sync::MutexGuard<'_, SessionInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[uniffi::export]
impl TwoMlsPqSession {
    /// This session's OWN send-group id — the classical half is present from
    /// creation, the PQ half empty until its deferred bootstrap (A.3). A per-endpoint
    /// value: each side's send group differs. The initiator's send-group id is the shared
    /// identifier both parties can name — it is the peer's receive group. That randomly-seeded, per-session group id is the session identifier; there is no
    /// separate derived id (a hash of the two client ids would be a pair fingerprint, not a
    /// session id — the same pair's every session would share it).
    pub fn send_group_id(&self) -> Option<CombinerGroupId> {
        let inner = self.lock();
        inner.send_group.as_ref().map(|sg| CombinerGroupId {
            classical: MlsGroupId {
                bytes: sg.classical.group_id().to_vec(),
            },
            // Empty until the deferred PQ half is bootstrapped (A.3).
            pq: MlsGroupId {
                bytes: sg
                    .pq
                    .as_ref()
                    .map(|pq| pq.group_id().to_vec())
                    .unwrap_or_default(),
            },
        })
    }
}
