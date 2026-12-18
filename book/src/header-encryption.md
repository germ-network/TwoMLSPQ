# Header Encryption

> **Reference only.** This chapter describes the live engine that wrote the stored rows. This package only reads those rows: the operations named here are not part of its API (see the [API Reference](./api-reference.md)).

> **Status: implemented.** Two key families — the classical half (`HeaderKey`) sealing
> message-path frames and the A.4 legs, the PQ half (`HeaderKeyPQ`) sealing the A.3/A.5
> frames, each keyed by its own ratchet's epoch — plus the **initiator's first frame**, which
> the library HPKE-envelopes (`[app_payload ∥ APQWelcome_A]` sealed to the
> peer's KP′) so the app-layer welcome is covered too; the peer opens it with
> `TwoMlsPqInvitation::open_initial`. Every outbound blob is opaque. The only remaining
> refinement is the *hybrid* nested envelope (open question #2) — the first-frame
> envelope is PQ-only today.

MLS PrivateMessage encrypts the message *content*, but its framing is plaintext:
`group_id`, `epoch`, `content_type`, and the entire `authenticated_data` field travel
in the clear (RFC 9420 §6.3). TwoMLSPQ's own frame layer adds a plaintext tag byte on
top. This chapter specifies the outer encryption layer — *header encryption* — that
makes every outbound blob a single opaque ciphertext, following the scheme the
classical stack (multiMLS-Swift `TwoMLS`) already ships.

**Sequencing:** the wire-format rework (always-staple the send-group commit; one
message-frame shape; retagging) landed first — tag values below refer to the reworked
[Wire Format](./wire-format.md). Header encryption is applied on top of those frames;
its rules are per-*stream* — which group's key schedule the frame's contents belong to —
rather than per-tag, with the A.4 legs following their inner message into the classical
stream.

**As shipped, in one paragraph.** `TwoMlsPqSession::encrypt`, `pending_outbound` (once
a recv group exists), and `pq_take_pending_outbound`/`pq_pending_outbound` (the session
self-drives the side-band, so there is no host `begin` return) all emit
`[12-byte random nonce][ChaCha20-Poly1305 ct+tag]`, the AEAD covering a length-prefixed,
optionally zero-padded plaintext — `[u32-LE frame_len][frame][padding]` (see **Frame length
prefix & padding** below). Message-path
frames **and the A.4 legs** key on
`exportSecret("germ.network.twomlspq.headerKey.v1", group_id, 32)` on the
recv group's **classical** half at its current classical epoch; the A.3/A.5 frames key
on `exportSecret("germ.network.twomlspq.headerKey.pq.v1", group_id, 32)` on the recv
group's **PQ** half at its current `pq_epoch` (the pre-A.3 `BOOTSTRAP_KP`, whose recv-PQ
group doesn't exist yet, falls back to the classical key). The receiver's
`open_incoming(blob) -> Option<OpenedFrame { kind, frame }>` trial-decrypts over both
per-epoch windows of its own send group's header keys (the classical window captured
beside the listen addresses; the PQ window captured at each `pq_epoch` advance; both
archived), returns the plaintext `frame` plus a routing `kind` (`Message` or
`PqSideBand { PqFrameKind }`), and the host routes `frame` to the existing plaintext
entry points — which also transparently open a sealed blob passed straight through, so
a host may skip `open_incoming` for the message path. The initiator's initial welcome
(invitation channel, no symmetric key yet) is the one frame not sealed here.

## What leaks today

The table lists what the bare MLS fields expose; every frame travels sealed (under the header seal, or for the initiator's initial welcome inside the §A.1 HPKE envelope), so only the two parties see them, never a network observer.

| Field | Where | What an observer learns |
|---|---|---|
| frame tag (`0x01`–`0x1D`) | first byte of every tagged frame | frame kind: establishment vs. rotation vs. PQ side-band activity (bootstrap, ratchet, re-key) |
| `group_id` | every `MLSMessage` | a stable per-direction session identifier — links every message of a direction across epochs, undoing the per-epoch rendezvous rotation for anyone who stores ciphertexts |
| `epoch` | every `MLSMessage` | commit cadence, message ordering, session age |
| `content_type` | every PrivateMessage | application vs. proposal vs. commit |
| `authenticated_data` | every PrivateMessage | the 32-byte per-round proposal hash; on rotation frames, and on an id-changing A.5 `Upd'` in the deployed-compatible [session profile](./session-lifecycle.md#session-profiles), the announced `ClientId` |
| Welcome plaintext | APQWelcome (both halves) | cipher suites, `KeyPackageRef`s of the joiner — linkable to published key packages |
| MLS version / wire format | every `MLSMessage` | protocol fingerprint |

The rendezvous scheme already unlinks *routing* across epochs; header encryption
extends that to the ciphertexts themselves, so a stored frame is one uniform blob
with no protocol fingerprint, no session identifier, and no visible side-band
activity.

## The classical precedent, verified

What multiMLS-Swift `TwoMLS` actually does (verified against
`SendGroup.headerEncrypt`, `ReceiveGroup.headerDecrypt`, `prepareCommit`,
`processNewEpoch`, `expectWelcome`, and the invitation flow):

- **Steady state — the header key is an exporter of the *opposite* group, at that
  group's current epoch.** Frames I send on my send group are sealed with
  `ChaChaPoly` under `exportSecret(label = "germ.network.pairwiseKeyExport",
  context = group_id, len = 32)` evaluated on **my receive group** (= the peer's
  send group) at the newest epoch I have applied there. It is *not* derived from the
  previous epoch of the sending group.
- **Rotation points.** When I commit my own send group (epoch `n → n+1`) I export
  its new header key and file it in my *receive window*, keyed as "the key the peer
  will seal under once they process this commit". When I apply the peer's commit to
  my receive group (epoch `m → m+1`) I re-derive my *send* header key from the new
  epoch. The two groups alternate commits, so the header key protecting each
  direction always comes from the freshest secret both parties provably share.
- **Why the opposite group:** the frame that *carries* a commit for epoch `n+1` is
  itself encrypted at epoch `n+1` — a receiver cannot derive anything from `n+1`'s
  secrets before decrypting that very frame. The sender's receive group is the
  freshest state the receiver is guaranteed to already have. (The previous epoch
  `n` of the same group would also satisfy the availability constraint, but it is
  strictly staler, and the cross-group derivation additionally ties the two
  directions' metadata protection together, complementing the cross-party PSK.)
- **Receive side: trial decryption over a bounded window.** The receiver keeps up to
  3 epochs of expected header keys (`EpochHistory`, `maxPrevousEpochs`) plus the
  establishment-phase keys, and tries each against an incoming blob. There is no key
  id or epoch hint on the wire; the blob is fully oblivious. Frames that cross a
  commit in flight decrypt via the older window entries.
- **Establishment, first round (no shared group yet):** every initiator frame is
  HPKE-sealed (`Curve25519_SHA256_ChachaPoly`) to the **init key of the recipient's
  KeyPackage** (`getHpkeInitKey` — the Welcome-encryption key, *not* the leaf-node
  encryption key), with `info` = recipient ClientId. The sealed plaintext is the
  *composed* first frame: the app-layer welcome (`AppWelcome.Combined`) together
  with the MLS welcome — the app payload is a parameter of group creation, so the
  library envelopes the whole thing.
- **Establishment, second round:** the joiner's return frame (carrying Group_B's
  welcome) is sealed under the symmetric exporter of Group_A at the epoch the joiner
  joined; the initiator pre-computed that key at creation and holds it in
  `reconnectArchive` until the return frame arrives (a classical multiMLS-Swift
  symbol — its name predates the split between establishment keys and the
  classical rejoin stash it also holds).

## Relation to the classical stapling construction

Classical TwoMLS staples the commit into the AD of a proposal and that proposal into
the AD of the app message, then header-encrypts the outermost message. Assessment:

- What it bought: no bespoke frame format (everything on the wire is one
  `MLSMessage`), atomic delivery, and mix-and-match resistance — the AD chain binds
  app message ↔ proposal ↔ commit, and the receiver *checks* each link (the
  proposal's AD must equal the commit bytes before the commit is applied; the app
  message's AD must hash to the proposal digest). Because AD is covered by
  PrivateMessage authentication, each link is authenticated once its carrier is
  processed, and MLS independently authenticates the commit itself during
  processing — nothing unauthenticated is ever *acted on*; "unchecked" refers only
  to the parse that extracts the nested bytes.
- What it costs: `authenticated_data` is **plaintext** in PrivateMessage, so the
  stapled messages are wire-visible metadata — stapling only works *because* the
  header layer hides it; parsing is a try-cascade over unauthenticated nested
  structure (`uncheckedAuthData`) with genuinely odd control flow; and the commit
  must still be applied before the app message riding with it can be decrypted, so a
  frame that fails late leaves the group advanced (the classical rejoin machinery —
  multiMLS-Swift's in-band recovery, no PQ counterpart — exists largely to recover
  from this).
- TwoMLSPQ replaced stapling with explicit length-prefixed tagged frames. The
  sender still writes the 32-byte proposal hash into the app message's AD, but —
  unlike the Swift stack — nothing on the receive side of this crate reads it back:
  the message-frame handler applies the commit and surfaces the stapled proposal's digest
  without comparing either against the app message's AD, and the AD is not exposed
  across the FFI. Component-binding today rests on the digest CommProtocol binds
  *inside the encrypted app payload*, not on the AD. Header encryption incidentally
  restores frame-level splice resistance against network adversaries: every outbound
  frame is sealed as one AEAD unit, so an adversary without the header keys never sees
  a frame's sections to recombine. Like metadata hiding, this is a sender guarantee.
  The receiver also accepts an already-opened frame (see **Receive rule**), so the
  property does not extend to anyone who holds opened frames or the keys. Peer-level
  mix-and-match hardening (checking the AD on receive, as classical does) remains a
  separate, worthwhile fix, orthogonal to this design.
- **Verdict: keep the frame format; do not import stapling.** Tagged frames keep
  the atomicity, parse cleanly, and their one real downside — a recognizable
  plaintext container — is exactly what header encryption removes.

## Design

### Sealed frame

Every blob that leaves the library is one of:

```
SealedFrame   = [12-byte random nonce][AEAD ct+tag]   ; steady state (symmetric)
EnvelopeFrame = [kem_output][AEAD ct+tag]             ; establishment only (HPKE)

; the symmetric AEAD's plaintext (never on the wire in the clear):
Plaintext     = [u32-LE frame_len][frame][zero padding]   ; padding: frame_len..pad_to
```

- The AEAD is a **single choice for the whole header layer** (the declared suite's
  header-AEAD facet, `providers::header_aead_suite()`, ChaCha20-Poly1305 today), *not*
  inherited from the
  group whose exporter produced the key. Both families — message-path (classical
  exporter) and PQ side-band (PQ exporter) — seal with this one AEAD; the two-family
  split only chooses which group half derives the key. The key length
  (`header_key_len` = the AEAD's `aead_key_size`) and the nonce length
  (`aead_nonce_size`) are both read from the chosen suite, so swapping the header AEAD
  is a one-line change with nothing downstream assuming a specific cipher or size.
  Empty AAD; the plaintext is a 4-byte little-endian length prefix, then the entire existing
  frame (tag byte included), then optional zero padding (see below).
  - *Why not the group's AEAD:* the PQ suite's AEAD is AES-128-GCM (128-bit key);
    sealing the side-band with the classical ChaCha20-Poly1305 (256-bit key) gives it
    the stronger primitive and better post-quantum headroom — matching the group's own
    AEAD there would be a downgrade. The header AEAD is a build-level constant (both
    parties must agree; there is no negotiation), so a per-deployment change is a
    recompile, and runtime negotiation would be a separate protocol addition.
- The HPKE envelope is the shipped §A.1 primitive: `hpke_seal` under the
  `0xFDEA` suite to the **PQ init key in the recipient's published KP′**, `info` =
  recipient ClientId. The two forms carry no discriminator; they never share a
  channel (envelopes travel only on the invitation channel, symmetric frames only
  on rendezvous addresses), so the receiver always knows which opener to use.
- No version byte, tag, key id, or epoch hint outside the encryption. A sealed frame
  is indistinguishable from random to anyone without the session's keys.

### Frame length prefix & padding

The symmetric AEAD's plaintext is `[u32-LE frame_len][frame][zero padding]`. The 4-byte
little-endian prefix is the *real* frame length; `try_open` reads it and returns exactly that
many bytes, so any trailing zero padding is stripped before a (trailing-byte-strict) decoder ever
sees it. The prefix is unconditional — every symmetric-sealed frame carries it, message-path and
side-band alike — so the wire grows a fixed 4 bytes per frame.

The padding is the optional half. A host declares a **frame-sizing intent** with
`set_pad_target(Some(n))`: when set, `seal_side_band` grows each side-band frame up to
`min(n, last_message_frame_len)` — the co-stapled message's size, capped at a push-payload budget
`n` — but only ever *grows* (a frame already larger, e.g. an A.3 Welcome' or A.5 Commit', keeps
its natural size). Message frames and return welcomes (`seal`) carry the prefix but are never
padded. With the intent set, an A.4/A.5 side-band frame and the message it is co-stapled with seal
to the **same length**, so an on-path observer — who sees the two as separately-delivered,
randomly-ordered payloads — cannot tell them apart by size. Absent the intent (`None`, the
default), frames go out at their natural size. The motivating forward-looking use of the same knob
is to *chunk* frames into fixed push-payload units.

### Key schedule

Two key families, and the rule is **each header key tracks the clock of the group its
frame's contents actually live in**. The **classical family** keys from the classical
halves and rotates with the classical epoch: it protects the message path *and* the two
A.4 legs, whose inner MLS messages are themselves classical-group application messages.
The **PQ family** keys from the PQ halves and rotates with `pq_epoch`: it protects the
A.3 and A.5 frames, which carry PQ-group handshake material.

The split matters because the classical and PQ ratchets run on **independent,
asynchronous cadences** — the classical ratchet is continuous (every message), the PQ
side-band is a slower turn-based exchange, and the two synchronize only at the A.4 bind
(partial PQ commit + the classical commit importing the exported PSK). An A.3/A.5
frame keyed by the classical epoch would have its outer-seal availability governed by
classical message volume: a frame in flight could be overtaken by classical epoch
advances unrelated to it and, past the classical retention window, become unopenable —
and those frames cannot be re-minted. Keying them by `pq_epoch` decouples them; their
small window covers any lag regardless of classical traffic. The A.4 legs accept that
coupling precisely because they *can* be re-minted (see the *rejected simplification*
below).

```
HeaderKey(G, e)   = exportSecret(label = "germ.network.twomlspq.headerKey.v1",
                                 context = group_id(G.classical),
                                 len = 32)  on G's classical half at epoch e

HeaderKeyPQ(G, e) = exportSecret(label = "germ.network.twomlspq.headerKey.pq.v1",
                                 context = group_id(G.pq),
                                 len = 32)  on G's PQ half at pq_epoch e
```

- **New labels**, distinct from each other (insurance against any group-id
  coincidence), from the classical stack's (`germ.network.pairwiseKeyExport`), the
  rendezvous exporter, and the PSK exporter — none of the derivations may collide.
- **Message-path keys are hybrid.** Group_A's classical key schedule absorbs the
  ML-KEM-derived APQ-PSK at creation (and again at every A.4 bind). Group_B is
  created classical-only pre-A.3, but its key schedule absorbs the **cross-party
  TwoMLS-PSK exported from Group_A's classical half** — whose epoch secrets are
  already ML-KEM-seeded — so Group_B's hybridness (and hence its header keys') is
  *transitive* through that PSK until its own PQ half lands at the A.3 bootstrap.
  Either way, a quantum adversary who breaks X25519 alone cannot reconstruct the
  epoch secrets the exporters draw from.
- **The remaining PQ-family keys are PQ-only — a deliberate, consistent failure domain.**
  No classical entropy ever enters the PQ groups (the A.1/A.4/A.5 PSKs are all
  ML-KEM-derived or PQ↔PQ), so `HeaderKeyPQ` lacks the classical half's hybrid
  cover. An adversary who breaks ML-KEM already breaks the PQ groups those frames
  service; the marginal loss is side-band *metadata* (PQ group ids, epochs,
  activity). The protocol-level remedy — a reverse (classical→PQ) PSK injection at
  A.4/A.5 commits, hybridizing the PQ groups' own key schedules — is noted as an
  open question, out of scope for the header layer. Note the scope shrank: the A.4 legs
  now key from the classical (hybrid) family, so what remains PQ-only is A.3 and A.5.
- **Rotation.** Message-path keys — and the A.4 legs' — refresh whenever the classical
  epoch advances (A.2 ratchet, rotation, A.4 bind). The A.3/A.5 keys refresh whenever
  `pq_epoch` advances — so an A.5 re-key *immediately* rotates the keys protecting
  subsequent A.3/A.5 metadata, rather than waiting for the next bind; its effect reaches
  the classical-family keys at the next A.4 bind, as elsewhere.
- A direction that never commits keeps one header key indefinitely; with 12-byte
  random nonces the birthday margin (~2⁴⁸ frames per key) is far beyond any
  realistic per-epoch volume, so no mid-epoch rotation is needed.

> **Rejected simplification — one classical family for *all* side-band streams.** Sealing
> every side-band frame under the classical family (the classical recv-group key is
> always available post-establishment, so it needs no second window or pre-A.3
> fallback) is rejected because it couples the frame's outer-seal availability
> to the *async* classical cadence: a frame in flight can be overtaken by
> classical epoch advances driven by unrelated message traffic and, once they exceed
> the classical retention window, become unopenable — a delivery-robustness dependency
> that shouldn't exist. Keeping A.3/A.5 on the PQ family removes it there (those frames key
> by `pq_epoch`, which only PQ commits advance) and additionally gives them immediate PCS
> at A.5.
>
> **Why the A.4 legs are the exception.** The argument above is about frames whose bytes are
> *pinned* — minted once and re-sent unchanged, so an epoch that moves underneath them is
> unrecoverable. That is no longer true of the legs: their inner MLS message rides the
> classical groups and is **re-minted** at the current epoch whenever that group moves
> (`rewrap_side_band`), so their availability window is the message path's own — "routable ⟺
> openable" — rather than an unbounded stall. They pay the coupling and get the *hybrid*
> header key the classical family had going for it. A.3/A.5 cannot be re-minted — a
> `Welcome'` and a `Commit'` are handshake messages, not payloads a sender can re-encrypt at
> will — so they keep the PQ family for exactly the original reason.

### Send rule

- **Message-path frames** (0x01 standalone welcomes and 0x03 message frames —
  `encrypt`'s output, welcome-or-commit staple included): seal under
  `HeaderKey(recv_group, current classical epoch)`.
- **A.4 legs** (0x17, 0x19): seal under the **classical** `HeaderKey(recv_group, current
  classical epoch)`, with side-band padding still applied. Their inner MLS message rides
  the classical groups (see [Wire Format](./wire-format.md)), so keying the outer seal by
  `pq_epoch` would leave the two clocks unrelated — the seal has to track the same epoch the
  leg's own re-wrap does. This also brings these two frames' metadata under the hybrid
  classical key schedule, which is the trade-off in the *rejected simplification* below,
  taken deliberately here and only here. The family is chosen by the leg's **carrier**, not
  its tag, so the one leg that is still PQ-carried — a CT retained across the upgrade from a
  build that carried the legs in the PQ groups — keeps the PQ family, exactly as the build
  that minted it sealed it. That keeps the rule above literally true of every frame.
- **Every other PQ side-band frame** (0x13, 0x15, 0x1B, 0x1D): seal under
  `HeaderKeyPQ(recv_group, current pq_epoch)` — the opposite PQ group at its `pq_epoch`.
  These still carry PQ-group handshake material, and their availability must not couple to
  classical traffic. This covers them however they reach the host, all surfaced by
  `pq_pending_outbound`/`pq_take_pending_outbound`: the responder replies
  (`pq_bootstrap_respond`'s 0x15, `pq_rekey_respond`'s 0x1D) **and the initiator frames the
  session auto-stages on a send — the A.5 `Upd'` (0x1B), plus the host-driven A.3
  `pq_bootstrap_begin` KP (0x13)**. Leaving any of them plaintext would fingerprint every PQ
  exchange by its first frame. The round's closing BIND is **not** a side-band frame: it
  rides the next message frame's staple and is sealed with the rest of that frame under the
  classical `HeaderKey` (below), so it never lands in this slot.
  - *Pre-A.3 fallback:* the one side-band frame whose recv-PQ group doesn't exist yet
    is the initiator's `BOOTSTRAP_KP` — its recv-PQ (Group_B.pq) is the very group the
    bootstrap creates. `seal_side_band` falls back to the **classical** `HeaderKey`
    for exactly that frame (a one-time establishment frame whose cadence is
    irrelevant, and the classical recv group always exists); the receiver opens it
    from its classical window via the dual-window `try_open`. Every steady-state
    side-band frame has its recv-PQ live and uses `HeaderKeyPQ`.
- Both keys are recomputed live (exporters work at the current epoch, which is
  exactly where the recv group sits); no send-side storage.
- **Pre-establishment (initiator between `initiate` and the return welcome):** no
  frame is sealed here because there is no recv group and thus no symmetric key. The
  operations that could otherwise emit a frame are blocked: `prepare_to_encrypt`
  needs the recv group to stage its proposal, rotation is additionally gated on
  `peer_confirmed` (both from the wire-format rework), and the session-driven side-band
  cannot open a round without both PQ halves live (`pq_halves_live`), so no A.4/A.5 stages
  pre-establishment. The one thing the initiator *does* emit — its initial welcome —
  travels the invitation channel (below).
- The acceptor always has a recv group from `accept()` onward, so *every* acceptor
  frame — including the first, whose staple slot carries `APQWelcome_B` — is
  symmetric, sealed under `HeaderKey(Group_A, join epoch)`. The initiator opens it
  from its window: see below.
- **Seal timing:** frames are sealed **on exit** — at the boundary where bytes leave
  the library — so the acceptor's welcome rides raw in the message frame's staple
  slot and the whole frame is sealed once (no double sealing). `pending_outbound`
  seals only when a recv group exists, so the initiator's plaintext initial welcome
  passes through and the acceptor's return welcome is sealed.

### Receive rule

There are **two receive windows**, one per family (the peer seals under *their* recv
group, which is my send group):

- **`recv_header_keys`** — `HeaderKey(send_group, e)` for each retained *classical*
  epoch of my send group. Captured live-at-epoch beside the rendezvous address in
  `record_listen_rendezvous` (exporters can't be derived retroactively), same call
  sites (group creation, the A.2/rotation commits in `prepare_to_encrypt`, the A.4
  bind, the `should_listen_on`/persist-encode backstops), same retention (the send-group
  storage probe). So for the message path, **a frame that can still be routed can
  still be opened**: this window is exactly the rendezvous listen window.
- **`recv_header_keys_pq`** — `HeaderKeyPQ(send_group.pq, e)` for recent `pq_epoch`s of
  my send-PQ group. Captured by `record_pq_header_key` wherever the send-PQ group is
  created or its `pq_epoch` advances (`initiate` / `pq_bootstrap_respond` create it;
  `pq_bootstrap_bind`, `pq_ratchet_bind`, `pq_rekey_respond`, `pq_rekey_apply` advance it). This window has
  **no rendezvous coupling** — the PQ side-band keeps no routing addresses of its own
  (routing stays classical). Retention is a plain keep-newest `PQ_HEADER_WINDOW = 4`;
  A.3/A.5 are turn-based with one op in flight, so `pq_epoch` moves slowly and a
  few keys cover any lag regardless of classical traffic — which is the whole point
  (see *rejected simplification*).

`open_incoming(blob)` / the receivers' `open_or_raw` trial-AEAD-open against **both**
windows (classical first, then PQ), newest epoch first in each. The two windows partition
the space between them, so a blob opens under exactly one key and there is no ambiguity —
but the family no longer *corroborates* the frame's kind: the classical window now opens
message frames, the A.4 legs, and the pre-A.3 `BOOTSTRAP_KP` alike, and only the A.3/A.5
frames are PQ-keyed. Routing is the inner tag's job (`opened_frame_kind`); the family is
merely which key worked. Each trial is one ChaCha20-Poly1305 open — DoS
cost is bounded and linear in the combined (small) window. On success it classifies
the opened frame's leading tag into `OpenedFrameKind` (`Message` for 0x01/0x03,
`PqSideBand { PqFrameKind }` for 0x13–0x1D) and returns `OpenedFrame { kind, frame }`;
the host routes `frame` by `kind`. On exhaustion it returns `Ok(None)` — "unknown,
drop it", which trial decryption makes literal: an out-of-window frame and garbage are
indistinguishable, by construction. An opened-but-unrecognized tag is
`DecryptionFailed`.

**Convenience:** `process_incoming` and the `pq_*` receivers transparently remove the
seal if present (`open_or_raw`), so a host may pass the sealed blob straight through
for the message path and skip the explicit `open_incoming` (it still needs
`open_incoming` to *route* side-band frames). An already-opened frame passes through —
it fails AEAD auth under every window key. This is a receiver convenience only. The
metadata-hiding property is a sender guarantee (every outbound frame is sealed), so
accepting an opened frame downgrades nothing an observer sees. Splice resistance
against network adversaries is likewise a sender guarantee: it holds because no frame
leaves unsealed, not because the receiver insists on the seal.

**Observability caveat:** desyncs that mls-rs would once have surfaced loudly can read
as a silent `None` here; a host tracking liveness should treat a run of `None`s on a
live session as a signal to re-establish the session (recovery is out-of-session —
none exists at this layer).

Frames that cross a commit in flight are covered by the window: if the peer sealed
under my send group's epoch `n` while my `n → n+1` commit was in transit to them,
the `n` entry still opens it (the same reasoning as the `send_psk_ledger`, and the
reason the window must be ≥ 2 even in the happy path).

### Establishment walkthrough

Alice initiates; Bob accepts (send groups per the [Session
Lifecycle](./session-lifecycle.md); this matches [Protocol Flows](./protocol-flows.md) §A.1
orientation and the crate's constructor names — Alice builds `Group_A` ≡ ASG).

1. **Alice `initiate(client, their_kp)` + `set_initial_app_payload`** — builds Group_A;
   captures `HeaderKey(Group_A, e₀)` into her receive window (piggybacked on the existing
   `record_listen_rendezvous` call). It composes `[app_payload ∥ APQWelcome_A]` and
   HPKE-seals it to Bob's KP′ inside the library, so `pending_outbound()` returns **one
   opaque envelope** — the first frame's metadata, *including the app-layer welcome that
   identifies the initiator*, is hidden without the host having to compose the envelope
   itself. (The `current_staple` — the message-frame staple form the peer idempotently
   skips — keeps the *plaintext* `APQWelcome_A`; only `pending_outbound` is the
   envelope.)
2. **Bob's host** opens it with `TwoMlsPqInvitation::open_initial(blob) -> OpenedInitial`
   (the establishment variant carries `{ app_payload, welcome, … }`; the invitation holds
   the KP′ private material; the call is decrypt-only
   and does **not** consume a single-use invitation). It validates the app-layer welcome
   and computes the spawn token over the **decrypted** frame — the token must be
   replay-stable across re-sends, and a re-sent envelope has a fresh HPKE ephemeral
   (different outer bytes, identical plaintext), which is exactly why `open_initial`
   returns the plaintext and the host keys the token on it. Then
   `receive(welcome, their_classical_kp, bootstrap_kp_commitment, spawn_token)` joins.
3. **Bob `receive`/`accept`** — joins Group_A, builds Group_B classical; captures
   `HeaderKey(Group_B, e₀)` into his window. His send key is
   `HeaderKey(Group_A, join epoch)` — derivable immediately.
4. **Bob's first frame** — a message frame with `APQWelcome_B` in its staple slot,
   sealed under `HeaderKey(Group_A, e₀)`. Alice's window (from step 1) opens it; she
   joins Group_B; her send key becomes `HeaderKey(Group_B, current)`. Both directions
   are now symmetric, and every subsequent frame — A.2 rounds, rotation, A.3
   bootstrap (whose PQ Welcome rides a sealed side-band frame, no envelope of its
   own), A.4, A.5 — follows the steady-state rules.

Replays and re-sends: `forward_group_id(spawn_token)` remains a pure table lookup,
and the content-keyed `processed_welcome_group_id` resolves a re-delivered welcome
directly. A **spent single-use** invitation has lost the KP′ private material and can
no longer `open_initial` a replayed envelope; hosts that need replay acknowledgment
after consumption use last-resort invitations.

Direct `accept()` keeps its plaintext-welcome signature (a test/embedded entry point
for callers that already hold a plaintext welcome); the normal path is
`initiate(…)` (+ `set_initial_app_payload`) → `TwoMlsPqInvitation::open_initial` → `receive`.

### Host routing and the API

Header encryption hides the leading tag byte, so the host cannot route a raw blob to the
`pq_*` entry points by its first byte; the wire boundary sits one step in:

- **`open_incoming(blob) -> Option<OpenedFrame { kind, frame }>`** — the session
  method: one trial-decrypt pass over the receive window, returning the plaintext
  frame plus its `kind` (`OpenedFrameKind::Message` for 0x01/0x03,
  `PqSideBand { PqFrameKind }` for 0x13–0x1D), or `None` if no window key opens it.
  The host routes `frame` by `kind` to `process_incoming` / `pq_ratchet_*` /
  `pq_rekey_*` / `pq_bootstrap_*`; those entry points keep their plaintext-frame
  signatures (and additionally auto-open a sealed blob, per the receive rule).
  `forwarded(spawn_token)` is untouched — it takes the token, not bytes.
- **Outbound is sealed inside the library** at every exit: `EncryptResult
  .cipher_text`, `pending_outbound()` (the acceptor's symmetric-sealed return welcome,
  the initiator's HPKE envelope), `pq_pending_outbound()`/`pq_take_pending_outbound()`
  (the auto-staged A.4/A.5 frames and the responder replies), and the host-driven
  `pq_bootstrap_begin` return. The exported
  `hpke_seal_to_key_package` / `hpke_open` pair stays for other stacks; the main path
  uses `initiate(…)` / `set_initial_app_payload` / `open_initial`.
- **Archive**: both receive windows (`recv_header_keys`, `recv_header_keys_pq`) ride
  in the session archive as parallel `(epoch, key)` lists, entries validated to 32
  bytes on restore.

### What this layer does and does not provide

Provides: metadata confidentiality (everything in the table above), unlinkability of
stored ciphertexts across epochs and across the two directions, uniform-looking
blobs, hybrid confidentiality for the metadata layer, whole-frame splice resistance
against network adversaries (a sender guarantee: it follows from sealing every outbound
frame, and receivers do not enforce it), and — because the outer keys are symmetric and shared —
the same deniability shape as the inner protocol.

Does not provide: timing obfuscation, or general traffic-analysis resistance beyond the
opt-in side-band sizing. (Length is now partly addressed: with `set_pad_target`, a side-band
frame pads up to its co-stapled message so the two are size-indistinguishable — see **Frame
length prefix & padding**. It does not hide *that* a side-band round occurred, and the message
stream itself is unpadded.) Also not provided: third-party-verifiable authenticity (either
key-holder can forge the outer layer —
by design; the inner MLS authentication is the arbiter); sender anonymity against
the rendezvous server within an epoch (routing already reveals the channel); and
protection of the very first envelope against a break of ML-KEM alone — see open
questions.

Non-committing AEAD note: trial decryption with ChaCha20-Poly1305 across the window
is safe here because every candidate key is honestly derived and secret; the
partitioning-oracle failure mode requires attacker-chosen keys, which this scheme
never has.

## Implementation

1. `providers.rs`: `header_aead_suite()` (the declared suite's header-AEAD facet) beside
   `pq_envelope_suite()` — the `CipherSuiteProvider`
   whose `aead_seal`/`aead_open`/`random_bytes`/`aead_key_size`/`aead_nonce_size` back
   the seal.
2. `session.rs`: `header_key(group)` and `header_key_pq(pq_group)` (length =
   `header_key_len()` = the header AEAD's key size) beside `rendezvous_secret`;
   `SessionInner::seal` / `seal_side_band` (three cases: classical+padding for the A.4
   legs, PQ for A.3/A.5, unpadded classical fallback for the pre-A.3 `BOOTSTRAP_KP`) /
   `try_open` (both windows) / `open_or_raw`; `record_listen_rendezvous`
   captures the classical header key into `recv_header_keys`, and `record_pq_header_key`
   captures the PQ header key into `recv_header_keys_pq` at each `pq_epoch` advance
   (`initiate`, `pq_bootstrap_respond`, `pq_bootstrap_bind`, `pq_ratchet_bind`,
   `pq_rekey_respond`, `pq_rekey_apply`); seal at every outbound exit (`encrypt` / `pending_outbound`
   classical; `pq_bootstrap_begin` and `pq_pending_outbound`/`pq_take_pending_outbound` via
   `seal_side_band`, whose `seal_with` carries the length prefix + optional `pad_target` padding);
   the session-driven `maybe_stage_next_round` auto-opens A.4/A.5 from `encrypt`; `open_incoming`
   with `OpenedFrameKind`; `process_incoming` and the `pq_*` receivers `open_or_raw`
   their input.
3. First frame: `set_initial_app_payload` attaches the app-layer welcome, and the library
   HPKE-envelopes `[app_payload ∥ APQWelcome_A]` to the peer's KP′
   (`key_packages::seal_initial_envelope`),
   returning it via `pending_outbound`; `TwoMlsPqInvitation::open_initial(blob) ->
   OpenedInitial` opens it (decrypt-only; does not consume the
   invitation). `current_staple` keeps the plaintext welcome.
4. Archive: `recv_header_keys` and `recv_header_keys_pq` as `(epoch, key)` entries,
   32-byte validated on restore.
5. Tests: sealed frames carry no plaintext framing; cross-commit crossing; restored
   session opens an in-flight frame (message *and* side-band); garbage → `None`;
   sealed side-band opens and classifies + full A.3/A.4/A.5 through sealed frames;
   an A.4 round survives classical churn that evicts the message window by re-wrapping
   (and its pre-churn bytes do *not* — the classical family's accepted cost); the
   pre-A.3 `BOOTSTRAP_KP` opens via the classical fallback; the initial
   envelope round-trips through `open_initial` (app_payload + welcome), a re-send
   changes only the outer bytes, a spent invitation can't open, and the initiator's
   staple stays the plaintext welcome.

## Open questions

1. **Hybrid envelope for the very first frame?** The §A.1 envelope is PQ-only —
   the inverse of the classical stack's X25519-only envelope. A nested seal
   (classical HPKE inside the PQ envelope, both init keys are already in the
   published pair) would make first-frame *metadata* survive a break of either KEM,
   for ~one X25519 op and ~100 bytes. The payload's own secrecy is already hybrid at
   the MLS layer; this is purely about Welcome metadata (KeyPackageRefs, suites,
   and the app payload now inside the envelope). Recommended, but it changes the
   published-KP consumption contract, so it should ride the same release as the
   envelope's first real adoption.
2. **Hybridizing the PQ groups** (the remaining PQ-family trade-off): `HeaderKeyPQ` is
   ML-KEM-only, so it falls to an ML-KEM-only break where the classical `HeaderKey`
   would not — accepted, because an ML-KEM break already exposes those frames'
   *content*, leaving only their metadata. A reverse (classical→PQ) PSK injection at the
   A.4/A.5 PQ commits would give the PQ groups' key schedules — and hence
   `HeaderKeyPQ` — classical cover, closing the one non-hybrid derivation. It is
   protocol-level (changes commit contents on both sides), so it belongs to a revision
   of the APQ binding, not the header layer. **Scope note:** moving the A.4 legs onto the
   classical carrier already brought *their* metadata under the hybrid family, so what
   this question still covers is A.3 and A.5.
3. **Receive-side AD checking** (from the stapling assessment): should the
   message-frame handler verify the app message's AD against the stapled proposal's
   digest (and, on a rotation commit, against the commit), restoring the classical stack's
   peer-level mix-and-match checks? Orthogonal to header encryption but adjacent —
   deciding it in the same review avoids re-opening the frame contract twice.
4. **Padding.** Out of scope here, but the uniform blob makes a future
   fixed-bucket padding scheme purely additive.
