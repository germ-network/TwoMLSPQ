# Protocol Flows

> **Reference only.** This chapter describes the live engine that wrote the stored rows. This package only reads those rows: the operations named here are not part of its API (see the [API Reference](./api-reference.md)).

The authoritative TwoMLSPQ / APQ protocol design: session establishment, the classical
ratchet, and the three PQ side-band operations, as message sequence diagrams. Appendix A
gives the granular MLS operations behind each.

This design rides with its implementation on purpose. A protocol design that does not is
drifting from it: the code cannot be reviewed against a spec in another repo, and a spec
cannot fail a test. Here, a flow and the code that implements it change in one commit.

Where this chapter and the rest of the book overlap, the altitude differs rather than the
content: [Session Lifecycle](./session-lifecycle.md) is the API caller's view of the same
three side-band flows (which function to call, in what order), while this is the protocol
they implement (which secret moves where, and why the epochs must line up). The
[Wire Format](./wire-format.md) is what they travel in.


## Sketch

APQ gives us a means for 2 parties to establish and evolve shared PQ cryptographic state, and to choose intervals to bind that PQ state to classical MLS group(s) that is the primary mechanism for a messaging session.

Unfortunately the full APQ commit as defined in the draft makes the full PQ commit, with a new leafNode, and updatePath, and a PQ cipher text, a prerequisite to decrypting appMessages in the corresponding classical group. This makes it impossible to implement the kinds of amortizing strategies that are currently deployed, if decrypting new messages is now contingent on first receiving a large PQ commit.

For parity with the current state of the art in hybrid 1:1 ratcheting sessions, we use APQ groups as our state machine, but separate the roles of

1. efficiently attaining PQ PCS in the classical group 
2. updating our PQ group state

that the APQ full commit currently accomplishes.

In its place we have two PQ operations:

1. A PQ ratchet
    1. Takes the following steps:
        1. The initiator (Alice) sends a PQ EK, as a dedicated side-band frame
        2. The respondent (Bob) picks a fresh random secret (S) and *seals* it to the EK — under a key bound to the KEM shared secret **and** a repeatable export of Alice's PQ group at its current epoch — returning `[enc][sealed S]` as a dedicated side-band frame. (Sealing a random S rather than using the KEM output directly is what lets Alice *open* it: ML-KEM decapsulation returns garbage, not an error, for a ciphertext answering a different ephemeral, so only the AEAD tag over S can reject a stale or misdirected ciphertext before it is injected. S is then hybrid-secure — it holds if either ML-KEM or the epoch secret does.)
        3. Alice opens S (an explicit receipt; a stale ciphertext fails here with her ephemeral and PQ leaf intact), imports it as a PSK into her PQ group as a partial commit, and binds it to her classical group, advancing both halves' epochs
            1. The corresponding classical commit imports a PSK from the PQ group, as the draft’s FULL commit would
            2. Since the PQ commit doesn’t have an update path, it is only encrypted with the previous group secret and not any PQ ciphertexts, so we can staple it to outgoing messages alongside the classical commit
            3. Alice can then discard the corresponding DK and S.
        4. On receipt of the stapled PQ and classical commits (one APQPrivateMessage staple advancing both groups' epochs), Bob can apply it and then discard S
    2. An attacker cannot compute the new PQ or classical group state without having had access to either the DK, or the shared secret S, in the window between when they were generated and discarded
    3. On receipt of the stapled PQ partial commit, Bob knows that it is his turn to initiate a PQ operation.
2. Re-key the PQ group
    
    We still need to regularly re-key the PQ group, on cadence, and to hand the PQ leaves to a credential the classical ratchet has already canonicalized (credential changes are proposed and approved in the classical ratchet — see the TwoMLS AS note below; the PQ re-key only catches the PQ leaves up):
    
    1. The initiator (Alice) sends a proposal to update her leafNode in the PQ half of the respondent’s (Bob’s) send group — the proposal replaces the *proposer’s* leaf
    2. On receipt, Bob makes a full commit in his send group — the one large updatePath commit of the round, which also replaces the *committer’s* leaf (this is where Bob’s own leaf catches up to a rotated credential)
        1. Like in TwoMLS, this full commit injects a PSK from the opposite send group.
    3. On receipt of Bob’s PQ commit, Alice applies it and acks: a pathless partial commit on her own send group importing a secret exported from the just-rekeyed group, bound to her classical group exactly as the PQ ratchet’s bind is — it rides her next classical commit as the staple. Deriving the secret requires having applied Bob’s commit, so an ack that applies at all is the receipt.
    4. On receipt of the stapled ack, Bob is now the initiator
    
    One round re-keys ONE group; the turn alternation brings the other group’s round next. The large updatePath commit happens in isolation on the PQ group, otherwise we block the classical ratchet on transmitting it — only the small pathless ack rides the classical staple.

**Who opens a round — the session, not the host.** The host never selects or opens A.4/A.5; the session self-drives them. Whenever it is our turn, the PQ side-band is idle and not wedged, and both halves are live (post-A.3), the next `encrypt` opens the next round automatically: an **A.5 re-key** if either leaf in the PQ half of our receive group (the group our A.5 re-keys) lags, else an **A.4 ratchet**. A leaf *lags* when it presents a credential id other than its owner's *current* canonical (classically committed) id; a same-id key refresh is not a lag. If the lagging leaf is ours, the round is the credential catch-up: our `Upd'`'s new leaf carries our current identity. We open it only once the peer has folded the classical offer that moved our leaf to our current id, so our leaf in the classical half of the peer's send group already presents it; until then the turn opens an A.4, because the peer admits a move only to an id it has committed. If it is the peer's, the round is the reciprocal catch-up: the peer's responder `Commit'` carries theirs. Opening is send-driven and best-effort (a transient staging failure just retries on the next send), and the frame it stages rides that same send's re-staple. So the abstract "initiator (Alice) sends…" above is, concretely, *Alice's next ordinary message once the turn is hers*. One subtlety: a rotation that lands while an A.4 is staged, or while an A.5 `Upd'` is in flight, does not re-mint that round, and a responder whose own rotation staple has not yet applied answers with a `Commit'` that moves nothing. Either way the leaf still lags after the round and the next turn's trigger opens the catch-up — a race costs one extra round, never a stall. The deployed Rust engine deviates here after a one-sided rotation; see [Shipped anomalies](./session-lifecycle.md#shipped-anomalies).

1. Session establishment
    1. Bob posts an APQ keyPackage
    2. Alice forms an APQ group (as her send group), sends the APQ Welcome
    3. Bob derives his send group from the classical half of Alice’s send group, with a PSK, inheriting the PQ initiation
        1. Bob’s send group starts with only its classical half — he doesn’t yet create the PQ half — so that he can immediately send app messages from his send group, with stapled classical keys.

Now we have two independent state machines.

1. Classical Ratchet
    1. The classical ratchet proceeds exactly as in TwoMLS, exchanging rounds of AppMessage + Proposal + Commit, all stapled together
    2. A sender commits to its send group only when it is **licensed** to (see Evidence-gating below), and only when it has something to commit: a peer proposal its app has approved (`queue_proposal`), or an owed PQ bind to discharge. Until then each frame re-staples the latest commit, and app messages keep flowing in the current epoch
    3. Such a commit also re-injects a cross-party PSK exported from the sender's receive group (the TwoMLS binding), but only when that group has **advanced** since the sender last bound it — i.e. when the peer has produced new entropy to entangle with (a peer commit or a PQ ratchet). Re-binding an unadvanced peer epoch would add nothing, so a commit with no new peer entropy carries no cross-party PSK (it still refreshes the sender's own leaf via the updatePath, and folds the peer's Update if it carries one). This is what keeps the two send groups entangled with each other's *current* state, rather than re-stating a binding already in force.
    4. Credential rotation rides this same ratchet (the TwoMLS AS): staged candidate credentials travel in the stapled Update proposals, the peer's approval of a proposal is the authorization, and the peer's commit canonicalizes the winner — the PQ leaves only catch up later (A.3/A.5)

### Evidence-gating: at most one commit outstanding, per direction

A sender may only commit **once the peer has demonstrably applied its previous commit**. Each
send group is a single-writer channel — only its owner ever commits in it — so this is a
per-direction rule, and it is the invariant two other properties silently rest on:

- **Any single frame heals the peer.** Every frame re-staples the sender's latest commit, which
  bridges a peer that is *at most one* commit behind. A sender that could commit twice while the
  peer was away would produce a staple nothing bridges — an unrecoverable `EpochDesync` in
  ordinary lossy messaging, rather than the re-establish-only edge it is.
- **A bind's staple provably survives until applied.** A bind's PQ half exists on the wire only
  as the current staple (§A.3–A.5); a superseded staple never re-sends, and by then `owed_bind`
  is consumed and the PQ exporter leaf is spent. If a sender could commit past an unapplied bind,
  the peer's recv-PQ mirror would permanently lose an epoch the sender's send-PQ has advanced
  past — and no classical reconnect repairs a PQ group.

**The evidence is the peer's stapled proposal, and it is in-protocol.** The peer builds its
`Upd(self)` in *its recv group*, which **is** our send group, so the proposal is bound to our
send group's epoch: an offer bound to our current epoch could only have been produced by a party
that had applied our commits through it. Our own commit invalidates any offer still in flight
(it was built for the prior epoch), and the peer re-proposes at the new epoch on its next frame —
so the license is re-earned exactly once per round trip. (The peer's *commit* proves the same
fact, but any frame carrying their commit also carries their proposal at our epoch — the frame is
`[staple][proposal][app]`, all sections mandatory — so proposal-evidence strictly contains
commit-evidence, and it also arrives on the frames where they don't commit.)

**The license is not approval, but it is authenticated.** It accrues at receive, independent of
`queue_proposal`: an offer the app never approves, is slow to approve, or whose credential the AS
would refuse still licenses the discharge — approval is the app's to withhold (it is the AS
authorization step, and folding stays gated on it), but the license is not the app's to stall, so
a bug or delay in approving a remote proposal can never block a bind's classical commit. What the
license does require is that the offer *validate* against our send group (the same
`validate_offered_update` a fold runs, applied here unconditionally): the epoch field of raw
proposal bytes is unsigned, so trusting it would let a malicious peer splice a higher epoch and
forge the license into discharging a bind the peer has not applied. A valid offer proves exactly
our current send epoch, and the watermark is stamped to that.

This was implicit for as long as folding an approved proposal was the *only* way to commit: the
fold IS the evidence, since `validate_offered_update` runs the offer through mls-rs against the
live send group and a stale-epoch offer is refused there. Committing without a fold (to discharge
an owed bind) needs the same license, so the watermark is now tracked explicitly rather than
inferred from the fold.

**Where each ratchet advances.** TwoMLS is a state machine advanced by sending and processing
messages: the PQ ratchet advances when a PQ step is processed, but the classical ratchet advances
only at `prepare_to_encrypt` — the host's own next send. So the library never commits classically
behind the app: a PQ trigger leaves an *owed* bind, and the discharge (fold or licensed
proposal-less commit) rides whatever round the host starts. There is deliberately no third reason
to commit — no commit on cadence merely because the license is present — since every commit of
ours invalidates the peer's in-flight offer, and committing every licensed round would churn
offers inside the window the peer's app has to approve them. A host that wants leaf-refresh PCS
faster than its PQ cadence should run the PQ ratchet faster; the bind carries both PCS sources.

> **Why the proposal and not the PSK.** The peer's commit that cross-injects a PSK exported from
> our send group at epoch *E* is also proof it applied *E* — it cannot export from a mirror it has
> not advanced. It is not used as the license because it rides **commits only**, and both
> directions would then gate on each other: two sides that commit concurrently (neither having
> seen the other's) each hold an unapplied commit and neither can produce the evidence that would
> release the other. The proposal rides **every frame**, commit or not, so the license cannot
> deadlock. (The injection remains a useful *check*, and the header-key application receipt —
> deleted with the retirement machinery — was the weaker version of the same idea: it proved
> transport-window position where the proposal proves MLS state incorporation.)

Independently, we have an exchange of large PQ key messages, carried as dedicated side-band frames alongside the classical ratchet. The state flip-flops when each direction has finished receiving a message from the other.

1. PQ operations
    1. At the end of session establishment, Alice and Bob now exchange (large) PQ messages independently of the classical ratchet
    2. Alice and Bob take turns initiating PQ operations. Alice is first, and makes a variation of PQ re-keying to bootstrap Bob’s group:
        1. (In place of a proposal) Alice sends a PQ keyPackage to Bob
        2. (In place of a commit) Bob constructs the PQ half of his send group from it and replies with a Welcome (for that group)
        3. Alice joins via the Welcome — signing in that group with KP′'s key, which her leaf there presents, until her own A.5 moves it — and closes the round with a bind, exactly as the PQ ratchet's — the only difference is where S comes from (a group exporter off the joined group's birth epoch rather than a KEM exchange). The bind rides her next classical commit as the staple; Bob takes the turn on applying it
    
    (Bob’s dedicated principal is selected at session establishment, not here. Alice started with a principal she generated to talk to Bob’s invitation principal; Bob accepts under a principal dedicated to Alice — his send group is created directly under it, and Alice adopts it when she joins his group. The PQ bootstrap and re-key only carry already-canonical credentials onto the PQ leaves.)

## Session establishment

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant KeyDir as Key Directory
    participant Bob

    Note over Alice,KeyDir: Alice registration
    Alice->>KeyDir: Posts an APQ keyPackage + delegate key

    Note over Bob,KeyDir: Bob registration
    Bob->>KeyDir: Posts an APQ keyPackage + delegate key

    Note over Alice,KeyDir: Alice connects to Bob
    Alice->>KeyDir: Queries for Bob's delegate key + keyPackages
    KeyDir->>Alice: Returns Bob's delegate key + keyPackages (incl. the APQ keyPackage)

    Alice->>Alice: Creates an APQ group from Bob's APQ keyPackage = Alice's send group
    Alice->>Bob: One HPKE envelope [ app payload ∥ APQ Welcome (Alice's send group) ],<br/>sealed to the PQ EK in Bob's APQ keyPackage. The signed app payload carries the welcome,<br/>Alice's CLASSICAL return keyPackage (all Bob needs — his send group starts classical-only),<br/>and a hash of Alice's PQ keyPackage (which travels later, in the PQ bootstrap side-band)

    Alice->>Bob: App messages in Alice's send group — each a fresh HPKE envelope to Bob's keyPackage (as the initial frame),<br/>re-stapling the APQ Welcome — any single one lets Bob join and read it. Once Alice joins Bob's send group she<br/>header-seals instead, still re-stapling the Welcome until her first commit supersedes it

    Note over Bob: Process Welcome
    Bob->>Bob: Processes the Welcome to produce a classical group
    Bob->>Bob: Forms his send group with a key exported from the classical half of Alice's send group (as a PSK),<br/>created directly under an Alice-dedicated principal (handing off from his invitation principal)
    Note over Alice,Bob: Bob's send group has no PQ half yet, so he can immediately send app messages.<br/>Alice adopts Bob's dedicated principal when she joins his send group.
```

At this point Alice's send group is a full APQ group. Bob's send group has only its classical half, but this session establishment is protected with the PQ key Bob posted, and the PQ leaf node key Alice sent within her APQ welcome. Because we exported keys from the PQ half of Alice's send group to its classical half, and then to Bob's classical half, Bob's send group is protected by the PQ key exchange. Bob can then immediately send messages to Alice.

At this point we assume a slow, failable bidirectional channel for Alice and Bob to exchange large payloads, carried as dedicated PQ side-band frames alongside the app messages on the send groups' classical halves. Every steady-state frame — message-path and side-band alike — leaves the library header-encrypted (sealed under a key exported from the receiving group), so frame metadata is not visible on the wire. In the pre-establishment window, until a party has a receiving group to export from, its app messages ride HPKE envelopes sealed to the peer's keyPackage (as the initial frame), not header-encrypted frames.

## Classical Ratchet

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant Bob

    Note over Alice,Bob: Alice round
    Alice->>Bob: App messages (Alice's send group) + stapled update Proposal for Alice in Bob's send group + the latest Commit to Alice's send group (re-stapled until superseded)
    Bob->>Bob: On receipt, applies the Commit to Alice's send group (if new), decrypts the app message, and surfaces the Proposal for app approval (queue_proposal)

    Note over Alice,Bob: Bob round
    Bob->>Bob: When his app has approved a Proposal, commits it to Bob's send group — re-injecting a cross-party PSK from Alice's send group only if it has advanced since he last bound it — then encrypts in the new epoch. With nothing approved he sends without committing.
    Bob->>Alice: Bob's AppMessage + stapled Commit + stapled Proposal for Alice's send group
```

## Finish PQ Setup

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant Bob

    Note over Alice,Bob: Bootstrap the PQ half of Bob's send group<br/>(Alice initiates — a variation of PQ re-keying)
    Alice-)Bob: (in place of a Proposal) PQ keyPackage for Alice, as a side-band frame.<br/>The keyPackage must name the established peer.
    Bob-)Bob: Constructs the PQ half of his send group from Alice's keyPackage,<br/>under his current — already dedicated — principal (no credential change here)
    Bob-)Alice: (in place of a Commit) Welcome (for that PQ half), as a side-band frame
    Alice-)Alice: Joins the PQ half of Bob's send group via the Welcome
    Alice-)Bob: Closes the round with a bind, exactly as the PQ ratchet's — S comes from a group exporter<br/>off the joined group's birth epoch rather than a KEM exchange. The bind rides her next<br/>classical COMMIT as the APQPrivateMessage staple (granular detail in A.3)
    Bob-)Bob: Derives the same S, applies both halves from the staple → Bob is now the initiator
    Note over Alice,Bob: The turn flips when Bob APPLIES the stapled bind — the initiator relinquishes at its<br/>terminal send, the responder takes the turn on applying it. Bob's dedicated principal<br/>was selected at session establishment (see above), not in this step.
```

## PQ Ratchet

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant Bob

    Note over Alice,Bob: PQ ratchet (Alice is the initiator this round)
    Alice-)Bob: PQ EK (encapsulation key), as a side-band frame
    Bob-)Bob: Picks a fresh random secret S and SEALS it to the EK — under a key bound to the KEM shared<br/>secret and a repeatable export of Alice's PQ group at its current epoch → [enc][sealed S]
    Bob-)Alice: [enc][sealed S], as a side-band frame
    Alice-)Alice: Opens S — the AEAD tag is the receipt (a stale or misdirected ciphertext fails here, her ephemeral<br/>and PQ leaf intact) — imports S as a PSK → partial commit in her PQ group (pq epoch advances)
    Alice-)Alice: Discards the DK and S — folded in, so nothing waits holding it
    Alice-)Alice: (at her next classical COMMIT) classical commit imports a PSK from the PQ group<br/>(no update path, so no PQ ciphertext — staple-able)
    Alice-)Bob: Ordinary message frame, stapling an APQPrivateMessage: the PQ partial commit + the classical commit
    Bob-)Bob: Applies both halves from the staple, then discards S
    Note over Alice,Bob: Bob now knows it is his turn to initiate the next PQ operation
```

## Re-key the PQ Group

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant Bob

    Note over Alice,Bob: PQ re-key (run on cadence, or to carry a credential the classical ratchet
    Note over Alice,Bob: has already canonicalized onto the PQ leaves).
    Note over Alice,Bob: The round's ONE large updatePath commit runs in isolation on the PQ group,
    Note over Alice,Bob: so the classical ratchet is not blocked
    Alice-)Bob: Proposal to update Alice's leafNode in the PQ half of Bob's send group, as a side-band frame
    Bob-)Bob: Full Commit in the PQ half of Bob's send group — the round's one updatePath commit, which<br/>also replaces Bob's own leaf (injects a PSK from the opposite send group's PQ half only<br/>if it has advanced since he last bound it)
    Bob-)Alice: Bob's Commit, as a side-band frame — re-sent until the ack answers it
    Alice-)Alice: Applies Bob's Commit, then acks: a pathless partial commit in the PQ half of her own send group,<br/>importing a secret exported from the just-rekeyed group at its NEW epoch (deriving it proves the apply)
    Alice-)Bob: The ack rides Alice's next classical COMMIT as the APQPrivateMessage staple — not a side-band frame
    Bob-)Bob: Applies both halves from the staple → Bob is now the initiator
    Note over Alice,Bob: One round re-keys ONE group — the turn alternation brings the other group's round next.<br/>The turn flips when Bob applies the stapled ack.
```

---

## Appendix A — Granular MLS Operations

The diagrams above treat each **send group** as one black box. In reality, Alice
and Bob each operate a **send group** (the group they alone commit to) and a
**receive group** (the other party's send group, into which they only propose).
A 1:1 TwoMLSPQ group therefore comprises two **send groups**:

- **ASG** — Alice's send group (Alice commits, Bob is a member)
- **BSG** — Bob's send group (Bob commits, Alice is a member)

Each **send group** is implemented as an **APQ group**
([draft-ietf-mls-combiner-02](https://www.ietf.org/archive/id/draft-ietf-mls-combiner-02.html)) —
not a single MLS group but two parallel
[RFC 9420](https://www.rfc-editor.org/rfc/rfc9420) MLS groups with
synchronized membership —

- a **PQ MLS group** (PQ-KEM / PQ-DSA ciphersuite), and
- a **classical MLS group** (traditional ciphersuite).

The two halves are bound by exporting a secret from the PQ group and importing
it into the classical group as a **PreSharedKey** proposal.

> **Implemented binding (conforms to draft -02).** The `apq_psk` follows the
> draft's Safe Extensions recipe (`draft-ietf-mls-extensions-08` §4.4) and is
> imported as an `application(3)` PSK:
>
> ```
> apq_exporter = SafeExportSecret(component_id = 0xFF01)   # consumed leaf of the PQ epoch's exporter tree
> apq_psk_id   = DeriveSecret(apq_exporter, "psk_id")
> apq_psk      = DeriveSecret(apq_exporter, "psk")
> ```
>
> The draft's bookkeeping rides with it: an `APQInfo` GroupContext extension
> (type `0xF0A1`) in both halves, and an `AppDataUpdate` proposal (type
> `0x0008`) in both commits of every FULL commit attesting the post-commit
> `(t_epoch, pq_epoch)` pair. [PSK Binding](./psk-binding.md) has the full
> recipe, [group rules](./group-rules.md) rule 7 the verification, and the
> [Wire Format](./wire-format.md) chapter the draft-02 conformance. Two
> deliberate deviations remain: `APQInfo` is written once at creation and
> never rewritten — epoch freshness lives in the per-commit `AppDataUpdate`,
> not a rewritten extension — and the A.4 injected secret `S` is Germ's own
> addition, an `external(1)` PSK with id `LE-u64(epoch) ‖ group_id ‖ 0x52`,
> kept disjoint from the exported application ids.

A full session is thus **four MLS groups**: `ASG-PQ`, `ASG-cl`, `BSG-PQ`, `BSG-cl`.

**Notation** (following the combiner draft):

- a trailing `'` marks an object in the **PQ** MLS group (`Commit'`, `Welcome'`, `Add'`, `Upd'`, `KP'`)
- an object without `'` is in the **classical** MLS group
- `PSK=apq_psk` is the PreSharedKey proposal (`psk_id=apq_psk_id`) carrying the secret exported from the paired PQ group
- bracket tags such as `[ASG-cl]` or `[BSG-PQ]` name the MLS group an operation runs in
- the crate's demo and tests share this orientation: the initiator is "Alice"
  and builds `Group_A` (≡ ASG), the acceptor is "Bob" and builds `Group_B`
  (≡ BSG)

**Commit vocabulary.** "Full/partial" is an MLS (RFC 9420) distinction, and this
doc uses it only in that sense: a **full** commit carries an updatePath (fresh
leaf — the PCS contribution); a **partial** commit is path-less. Draft -02
overloads the same words for a different axis — its FULL commit is the composite
PQ-commit + paired-classical-commit operation (mandatory for Add/Remove), its
PARTIAL commit a classical-only commit — but this design decomposes the draft's
FULL commit and does not use that pair. Our three operations, by name:

- **Classical-ratchet commit** (A.2) — classical-only. Folds the peer's
  approved Upd (so it carries an updatePath) and re-injects the cross-party
  TwoMLS PSK **when the peer's send group has advanced** since the last binding
  (otherwise it carries no PSK — see §Classical Ratchet). In -02's terms, a
  PARTIAL commit.
- **PQ ratchet bind** (A.4) — both halves advance: a path-less PSK-injection
  Commit' (cheap — no per-member PQ ciphertexts) plus the classical commit
  importing the re-exported `apq_psk`, carried together as the -02 `APQPrivateMessage`
  the message frame staples. Introduces PQ Post-Compromise Security.
- **PQ re-key** (A.5) — ONE updatePath Commit' in the PQ group alone (the
  expensive leaf rotation, run rarely, off the classical ratchet's critical
  path), answered by the initiator's ack — which is structurally the A.4 bind:
  a path-less partial Commit' plus its classical partner, stapled as one
  `APQPrivateMessage`. One round re-keys one group; the turn alternation
  covers the other.

What -02 calls a FULL commit is, here, the bind — which closes every round
(A.3, A.4 and A.5 alike); the re-key's standalone updatePath Commit' is our
extension to the draft.

### A.1 Session establishment (granular)

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant KeyDir as Key Directory
    participant Bob

    Alice->>KeyDir: Publish APQKeyPackage = { KP' (PQ), KP (classical) } + delegate key
    Bob->>KeyDir: Publish APQKeyPackage = { KP' (PQ), KP (classical) } + delegate key

    Note over Alice,KeyDir: Alice connects to Bob
    Alice->>KeyDir: Fetch Bob's delegate key + APQ keyPackage
    KeyDir->>Alice: Bob's KP' (PQ) + KP (classical)

    Note over Alice: Build Alice's send group (ASG) as an APQ group
    Alice->>Alice: [ASG-PQ] Add'(Bob KP') + Commit' → ASG-PQ epoch 1
    Alice->>Alice: Export apq_psk from ASG-PQ (Safe Extensions, component 0xFF01)
    Alice->>Alice: [ASG-cl] Add(Bob KP) + PSK=apq_psk + Commit → ASG-cl epoch 1 (PQ-seeded)

    Alice->>Bob: One HPKE envelope [ app payload ∥ APQ Welcome = { Welcome' [ASG-PQ], Welcome(PSK) [ASG-cl] } ],<br/>sealed to the PQ EK in Bob's KP'. The signed app payload carries: the welcome pair, Alice's CLASSICAL<br/>return KP (for Bob's Add(Alice) into BSG-cl), and H(Alice's KP') — the PQ keyPackage itself travels<br/>in A.3 and must verify against this signed hash
    Alice->>Bob: App messages [ASG-cl] — each re-wrapped in a fresh HPKE envelope to Bob's KP' (as the initial frame above),<br/>re-stapling the APQ Welcome — any single one is a complete establishment vector (Bob can join and read it),<br/>so the initial frame need not survive. Alice has no receiving group to header-seal against until she joins BSG-cl —<br/>after that she header-seals, re-stapling the Welcome until her first commit
    Alice-->>Bob: (parallel) A.3 bootstrap KP frame [0x13][KP'] in its OWN fresh HPKE envelope, coin-flipped onto the outbox with the reply.<br/>Same raw-blob outer shape as the reply (no outer tag) — Bob holds it in memory until establishment, then feeds pq_bootstrap_respond (A.3)

    Note over Bob: Join Alice's send group (both halves)
    Bob->>Bob: Process Welcome' → join ASG-PQ, then Welcome(PSK) → join ASG-cl

    Note over Bob: Create Bob's send group (classical only, for now)
    Bob->>Bob: Mint an Alice-dedicated principal (handing off from the invitation principal)
    Bob->>Bob: Export key from ASG-cl
    Bob->>Bob: [BSG-cl] Create group + Add(Alice) seeded with PSK from ASG-cl → BSG-cl epoch 1,<br/>created under the dedicated principal
    Bob->>Bob: Mint the signed establishment handoff (identity/anchor delegates the dedicated key,<br/>binding sha256(Welcome)) and install it → staple becomes [0x0B][blob][Welcome]. Non-emittable until installed.
    Note over Alice,Bob: BSG-PQ is deferred so Bob can send app messages immediately (see A.3).<br/>Alice PAUSES on the 0x0B staple, verifies the delegation, then re-feeds to adopt Bob's dedicated principal.
```

**The return key package is classical-only; the PQ key package travels in A.3, hash-bound.**
Bob's send group is created classical-only (BSG-PQ is deferred to A.3), so the establishment
envelope needs to carry only Alice's classical return key package. Alice's PQ key package for
BSG-PQ is delivered where it is consumed — A.3's first side-band leg — and the signed app
payload binds it in advance: it carries a hash of the PQ key package, and Bob verifies the
key package A.3 delivers against that hash before constructing BSG-PQ around it. The binding
is what roots the PQ leaf in the signed identity envelope: the side-band channel is
confidential to the established peer, but a bare MLS key package message carries no anchor
signature of its own.

The implementation matches: `initiate` pre-commits the bootstrap key package
(`bootstrap_kp_commitment()` exposes the hash for the host's signed payload),
`receive`/`accept` take the classical return KP plus the commitment,
`pq_bootstrap_begin` sends the retained pre-committed KP — never a fresh mint — and
`pq_bootstrap_respond` rejects a KP′ hashing to anything else (`BootstrapKpMismatch`).
When the commitment is pinned it REPLACES the names-the-established-peer equality: it is
strictly stronger (it pins the exact committed bytes, identity included), and unlike the
live-principal check it still admits the committed KP after a Phase 8 rotation that
completed before A.3 ran — the KP′ then carries the establishment credential, and A.5
hands the PQ leaves to the rotated one (PQ leaves lag credentials by design).

**One envelope, two shapes (either/or).** The "∥" above is not concatenation. A host app
payload must be establishment-self-sufficient — it carries the welcome and the return key
package *inside* the signed envelope — and when one is present the composer omits the bare
`welcome`/`return_key_package` sections; the bare shape (no app payload) exists for hosts
without an identity envelope. Exactly one of the two shapes is on the wire. Note also that
step 8's "app payload" is that signed identity envelope; the "app messages" of step 9 are the
ordinary application ciphertexts stapled to each pre-establishment frame — different things.

**Born-dedicated credential delegation (contract 26).** Bob's send group is created under a
freshly-minted *dedicated* principal (step 7 above), so the credential Alice reads out of its
creator leaf is one she initiated no exchange toward — unlike every other credential the
receive path admits, nothing has signed a delegation to it. The cross-party PSK weld proves the
group was made by the invitation holder; it does **not** prove the *identity* delegated the
dedicated key. That delegation rides the establishment wire as a **signed handoff**: Bob's
staple becomes `ESTABLISHMENT_HANDOFF_TAG` (`0x0B`) — `[0x0B][len][signed blob][len][APQWelcome_B]`
— wrapping the *unmodified, spec-conformant* welcome next to a host-minted artifact whose
signatures bind `sha256(welcome)` (card: the identity's `IdentityDelegate` + the dedicated
agent's proof-of-possession; anchor: the invitation/retired agent + anchor + new agent). The
crate treats the blob as opaque — the app mints and verifies it.

The credential-differ rule keys everything off the leaf, not the parameter: `receive` mints the
dedicated principal only when `new_client_id` **differs** from the invitation identity (an equal
id degenerates to the nil topology, staple unchanged), and a session that owes a delegation is
**non-emittable** at every door until `install_establishment_envelope` supplies it. On the
initiator, a `0x0B` staple **pauses** `process_incoming` (`DecryptResult.pending_establishment` —
a pure parse: nothing joined, consumed, or persisted) so the app can verify the artifact against
the surfaced welcome, then completes via the stateless re-feed `process_incoming_approved`, which
pins the exact `(envelope, welcome)` pair by digest and requires the joined creator leaf to equal
the id the verified delegation names. A **bare** welcome whose creator differs from the invitation
identity is refused at the join (`EstablishmentEnvelopeRequired`) — a born-dedicated establishment
must arrive enveloped, so the un-enveloped form can never smuggle an undelegated credential in on
the weld alone. The envelope structurally outlives the initiator's join: Bob's staple is replaced
only by his first *fold*, and no fold can occur before Alice joins (nothing has driven a commit),
so a dropped early frame heals off any later one.

**Envelope framing & parallel KP′ delivery.** The §A.1 envelope is a RAW HPKE blob with
**no outer tag** — `[u32-LE kem_output_len][kem_output][ciphertext]` — because the invitation
channel already routes it to the HPKE opener and an outer tag would only fingerprint which
frames carry PQ material. The HPKE plaintext LEADS with an authenticated tag that selects the
frame kind: `ESTABLISHMENT_VECTOR_TAG` (`0x07`) for the reply's four sections
(`[app_payload][welcome][return_key_package][stapled_message]`), or `PQ_BOOTSTRAP_KP_TAG`
(`0x13`) for the verbatim A.3 bootstrap KP. This is the same discipline the tag space follows
throughout — transport limits which keys decrypt, then the inner authenticated tag guides
parsing (like the `0x03` message frame's `0x01`/`0x00` staple slot). Because the KP bytes are
pre-committed at `initiate` (`pq_bootstrap_envelope`), the initiator ships that KP frame IN
PARALLEL with the reply — its own fresh HPKE blob, coin-flipped onto the outbox — so an
acceptor already holding the KP′ when its return welcome goes out sends `Welcome'` alongside it
and A.3 completes ~one round trip sooner. The first emit registers the A.3 round exactly as
`pq_bootstrap_begin` does; every later pre-establishment send re-seals the retained frame under
a fresh HPKE ephemeral (unlinkable) without advancing state. The acceptor holds an
early-arriving KP frame in memory, unarchived, and applies it only after the AppWelcome
verifies and the hash matches — the apply gate is structural (`pq_bootstrap_respond` cannot run
before `receive` creates the session). See A.3.

**The envelope seal binds the declared suite.** Every §A.1 HPKE seal/open passes the
declared suite's framing bytes — `[version][classical suite][pq suite]` — as AAD, **derived
locally on both sides and never transmitted**: the sender from its build, the receiver from
its invitation (whose posted keyPackage publicly named the pair in the first place). A peer
declaring a different pair or framing version fails the AEAD tag, so the classical half —
which the HPKE operation alone never touches — is downgrade-bound into establishment at zero
wire bytes. See [wire format](./wire-format.md) and
[cipher suites](./cipher-suites.md).

### A.2 Classical ratchet (granular) — classical-only commits

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant Bob

    Note over Alice,Bob: App data + leaf updates ride the classical groups only.<br/>PQ groups stay idle — PQ security is retained from the last PQ ratchet bind (A.4) / PQ re-key (A.5).<br/>Credential rotation rides these same Upd proposals (TwoMLS AS): a staged candidate's<br/>credential travels in Upd(self) — the peer's approval authorizes it and the peer's commit canonicalizes it.

    Note over Alice,Bob: Alice round
    Alice->>Alice: [ASG-cl] If an app-approved Upd(Bob) is queued: Commit(Upd(Bob) [+ PSK from BSG-cl iff BSG-cl advanced]) → new epoch.<br/>Otherwise no commit — the previous Commit is re-stapled.
    Alice->>Bob: AppMessage [ASG-cl] + stapled Upd(Alice) proposal for [BSG-cl] + stapled latest Commit [ASG-cl]
    Bob->>Bob: Apply Commit to [ASG-cl] (if new), decrypt app msg, surface Upd(Alice) for approval (queue_proposal)

    Note over Alice,Bob: Bob round
    Bob->>Bob: [BSG-cl] Commit(approved Upd(Alice) [+ PSK from ASG-cl iff ASG-cl advanced]) → new epoch (or no commit if nothing approved)
    Bob->>Alice: AppMessage [BSG-cl] + stapled latest Commit [BSG-cl] + stapled Upd(Bob) proposal for [ASG-cl]
    Alice->>Alice: Apply Commit to [BSG-cl] (if new), decrypt app msg, surface Upd(Bob) for approval
```

### A.3 Finish PQ setup (granular) — bootstrap BSG-PQ (Alice initiates)

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant Bob

    Note over Alice,Bob: BSG is classical-only after establishment. Create BSG-PQ via a<br/>variation of PQ re-key. Alice goes first.

    Alice-)Bob: PQ keyPackage KP'(Alice) for BSG-PQ, side-band frame  (in place of a Proposal).<br/>KP' must name the established peer, else the bootstrap is rejected.
    Bob-)Bob: [BSG-PQ] Create group + Add'(KP' Alice) + Commit',<br/>under Bob's current — already dedicated — principal
    Bob-)Alice: Welcome' [BSG-PQ], side-band frame  (in place of a Commit)
    Alice-)Alice: Join [BSG-PQ] via Welcome'

    Note over Alice,Bob: Alice closes the round with a bind, exactly as in A.4 — the only<br/>difference is where S comes from: a group exporter rather than a KEM exchange.

    Alice-)Alice: Export S from the birth epoch of [BSG-PQ] (cross-party domain)
    Alice-)Alice: [ASG-PQ] PSK=S + Commit' (no updatePath — PARTIAL) → pq_epoch++

    Note over Alice,Bob: Half-committed, exactly as in A.4 — and it matters more here, since<br/>the trigger is INBOUND: a welcome arrived, which says nothing about whether Alice<br/>has anything to send. Committing classically on arrival would advance her epoch<br/>with no frame to carry the bind across.

    Alice-)Alice: (at the next classical COMMIT) export apq_psk from the reserved ASG-PQ epoch
    Alice-)Alice: [ASG-cl] PSK=apq_psk + Commit, folding Bob's approved Upd → classical epoch++
    Alice-)Bob: Ordinary message frame — staple = APQPrivateMessage (t_message = the classical Commit, pq_message = Commit'), plus Upd(Alice) + app
    Bob-)Bob: Derive the same S from [BSG-PQ] — same epoch, same domain — then from the staple<br/>apply pq_message to [ASG-PQ], then t_message to [ASG-cl]
    Note over Alice,Bob: Both send groups are now full APQ groups. Bob's dedicated principal was<br/>adopted at establishment (A.1) — if a rotation has since been canonicalized in the classical<br/>ratchet (A.2), the new PQ leaves simply carry the current credential (catch-up). BSG-PQ binds<br/>into BSG-cl at the next PQ ratchet (A.4, run by Bob on his send group) — classical never blocks<br/>on PQ, so this defers freshness, not liveness. Turn flips — Bob is now the initiator.
```

**Parallel pre-delivery.** The KP′ of step 1 is the one pre-committed at establishment
(`initiate` mints it; A.1's signed payload carries its hash), so it need not wait for the
round to open post-establishment. The initiator ships it IN PARALLEL with the A.1 reply, in
its own fresh HPKE envelope (`pq_bootstrap_envelope`) — same raw-blob outer shape as the reply,
told apart by the inner `0x13` tag. An acceptor that already holds the KP′ when its return
welcome goes out runs step 2 immediately and sends `Welcome'` (step 3) alongside the return
welcome, so A.3 completes ~one round trip sooner. Emitting the parallel frame registers the
round on the initiator (so `pq_bootstrap_begin` becomes idempotent — it re-seals and returns
the retained frame instead of registering again — and an early `Welcome'` is
already expected); the acceptor holds an early KP frame in memory, unarchived, applying it only
after the AppWelcome verifies and the hash matches — the apply gate is structural
(`pq_bootstrap_respond` cannot run before `receive` creates the session). If the parallel frame
is dropped, the round self-heals: the initiator re-sends it pre-establishment and falls back to
the steady-state side-band (step 1 above) after the cutover.

**Routing the parallel frame on the acceptor.** The envelope carries no session id, and one
reusable invitation spawns many sessions, so the acceptor cannot route the KP′ by transport
address. It self-routes by content: the invitation keeps a commitment table (`H(KP′) → spawned
group id`, populated at `receive` from the commitment it was already given), and
`bootstrap_kp_group_id(kp_frame)` hashes the framed KP′ to resolve the owning session — the
bootstrap-KP counterpart of `forward_group_id`/`processed_welcome_group_id`. Because the table
key is `H(KP′)`, a frame that resolves can never fail `pq_bootstrap_respond`'s own hash check.

**Why the bind leg exists.** Without it A.3 is the only two-leg operation, and the turn has to
pass at Bob's *send* rather than at an apply — so Bob's next send would open the next A.4 round
(advancement is send-driven) while his own Welcome' is still unconfirmed, and the two operations
contend. The bind makes A.3 a well-formed round (initiator → responder → initiator, as A.4 and A.5
already are), so the usual rule applies unchanged: **the initiator relinquishes at its terminal
send, the responder takes the turn on applying it.**

**The receipt is free.** S is derivable only from *inside* [BSG-PQ], so a bind that applies at all
is proof Alice joined — the confirmation is a side effect of entropy Alice had to chain anyway,
not a payload. An ack frame would prove the same thing and do no work. Both parties derive the
same S independently from the same (group, epoch, domain), so it is never transmitted.

**Ordering constraint.** The exporter leaf is consumed on first export, so A.3's bind spends the
cross-party leaf of [BSG-PQ]'s birth epoch — on **both** sides, each in its own copy: Alice
exports it from her recv mirror to build the bind, and Bob exports it from his send group to
apply it. A later A.5 re-key must not re-export that epoch from either. (Both watermarks are
load-bearing; omitting the responder's makes the next re-key fail on a consumed leaf.)

### A.4 PQ ratchet (granular) — PQ partial commit (no updatePath) + classical commit, stapled

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant Bob

    Note over Alice,Bob: Alice is initiator → operates on her send group (ASG).<br/>Lightweight KEM EK/CT exchange injects fresh PQ entropy S without a PQ updatePath.<br/>The legs travel as app messages in each sender's own CLASSICAL send group — fresher<br/>authentication — while S stays bound to [ASG-PQ] through the seal below.

    Alice-)Alice: Generate fresh PQ EK, DK
    Alice-)Bob: PQ EK (fresh encapsulation key) — an MLS application message in [ASG-cl], as a dedicated side-band frame.<br/>Bob authenticates it (Alice's leaf signature AND current-epoch proof) by DECRYPTING it before responding
    Bob-)Bob: Pick a fresh random S, encapsulate to EK, and SEAL S under a key bound to the KEM shared<br/>secret + a repeatable export of [ASG-PQ] at its current epoch → [enc][sealed S]
    Bob-)Alice: [enc][sealed S] — an MLS application message in Bob's OWN send group [BSG-cl], as a dedicated<br/>side-band frame (his leaf signature and epoch proof authenticate the CT the same way).<br/>Not Alice's group — his mirror of it holds his uncommitted Upd, which would block the encrypt
    Alice-)Alice: Open S — the AEAD tag is the explicit receipt: a stale or misdirected ciphertext fails HERE,<br/>with EK/DK and her PQ leaf intact (ML-KEM decapsulation alone returns garbage, not an error)

    Alice-)Alice: [ASG-PQ] PSK=S + Commit' (no updatePath — PARTIAL, so it stays small) → pq_epoch++<br/>(psk_id carries the 0x52 injected-secret domain byte)
    Alice-)Alice: Discard DK and S — the secret is folded in, so nothing waits holding it

    Note over Alice,Bob: The APQ pair is now half-committed: PQ has moved, classical is OWED.<br/>The attestation (t_epoch, pq_epoch) is now a RESERVATION on the next classical commit.<br/>Alice keeps sending at her current classical epoch, so nothing stalls — and nothing<br/>is held but the PQ commit's bytes, since apq_psk is not exported yet.

    Alice-)Alice: (at the next classical COMMIT) export apq_psk from the reserved ASG-PQ epoch
    Alice-)Alice: [ASG-cl] PSK=apq_psk + Commit, folding Bob's approved Upd → classical epoch++
    Alice-)Bob: Ordinary message frame — staple = APQPrivateMessage (t_message = the classical Commit, pq_message = Commit'), plus Upd(Alice) + app
    Bob-)Bob: From the staple: apply pq_message to [ASG-PQ], then t_message to [ASG-cl], discard S
    Note over Alice,Bob: Turn flips — Bob initiates the next PQ ratchet on his send group (BSG)
```

**Authenticating the legs (MLS signatures, not a ratcheted MAC).** Each leg — the EK and the
CT — travels as an **MLS application message** in its own sender's send-classical group, not
as raw key bytes. Decrypting a leg is therefore what authenticates it, with MLS's two factors: the
sender's **leaf signature** and proof of the group's **current epoch** (the receive ratchet
will not decrypt without the epoch secrets). Two properties follow that a bare frame lacked:

- **Post-compromise security of the authentication.** A stolen leaf **signing key alone** can
  no longer forge a leg the peer acts on — the forger also needs the current epoch secrets,
  which a round the attacker missed has already rotated away. Pre-healing (the attacker still
  holds current state) is unavoidable and equivalent to forking any ratchet; the point is that
  the forgery power does **not** outlive one healed round. 
- **No forged-EK wedge.** A leg that fails authentication is rejected with **no state change**:
  the header seal drops a network tamper before MLS is even invoked, and a forged or stale EK
  never drives the responder into a half-open `Responding` state (the failure mode a bare,
  signature-less EK created). The `pq_inflight` guard, checked before the mutating decrypt, is
  what keeps a re-sent leg idempotent — a replayed application frame does not re-decrypt.

**Why the classical group carries them.** Both factors heal *faster* there: the classical
leaf and epoch secrets rotate every round and adopt a principal rotation as soon as it is
canonicalized, while a send-PQ leaf lags until an A.5 catch-up. Nothing is given up in
strength — both halves sign Ed25519 (the PQ suite is confidentiality-only), so the signature
factor is classical either way, and the classical epoch secrets are ML-KEM-seeded through the
APQ PSK. The round's tie to [ASG-PQ] is unaffected: the seal over `S` is keyed by a repeatable
export of that group, so a CT answering a different group or epoch still fails its open. Each
leg rides its own sender's group because the responder cannot mint into the mirror the EK
arrived in — that mirror holds its uncommitted `Upd`, and mls-rs refuses to encrypt while a
by-ref proposal is cached, which would strand the round with the EK already spent.

The cost is that a leg's ciphertext is pinned to the classical epoch it was minted at, an
epoch ordinary traffic advances — so an unanswered leg is **re-minted** at the current epoch
on each send (`rewrap_side_band`). What survives a stall is the round, not the bytes. That
re-minting is also why both receive paths reject a leg whose epoch is *below* the receiver's:
one leg now exists as several valid wraps, and answering a superseded one after its round had
closed would park a responder against an ephemeral the initiator has already discarded.

In exchange, opening and answering a round are purely classical mutations — the PQ half is
read once, through the repeatable exporter that keys the seal — so neither costs the
**`Checkpoint`** the send-PQ form needed (`Core` already carries them); only the bind, which
commits the PQ half, still checkpoints. The seal over `S` is unchanged — it still provides
the explicit receipt below.

**Why the PQ half cannot wait, and the classical half must.** `apq_psk` is exported from the PQ
group's POST-commit epoch, so the classical commit cannot even be built until the PQ one has
applied. That ordering is forced — and it is what lets `S` be folded in and wiped immediately
rather than held.

The classical half is the opposite. Applying it advances the epoch Alice's ordinary traffic
rides, onto a commit whose `apq_psk` the peer can only derive from this bind's PQ half. Applied
at the trigger, every frame Alice sends before the bind lands is undeliverable — and in A.3 the
trigger is inbound, so she may have nothing to send at all.

Note what is NOT held: `apq_psk` is exported at the commit that consumes it, not at the trigger.
The exporter leaf is spent on first use and cannot be re-derived, so exporting early would mean
carrying live key material — and archiving it — across a wait we do not bound. Deferring the
export leaves only public commit bytes waiting.

**The bind is not a frame. It is an `APQPrivateMessage` in the staple slot.**
draft-ietf-mls-combiner-02 §7 defines it, and defines no `APQCommit` — a FULL commit travels as a
message carrying both halves:

```
struct {
  MLSPrivateMessage t_message;
  MLSPrivateMessage pq_message;
} APQPrivateMessage
```

So the bind rides the ordinary message frame, as its staple. Three things follow, each a
mechanism we would otherwise have had to invent:

- **A lost bind heals itself.** The staple is re-sent on every frame until superseded, so the PQ
  commit re-staples for free. Nothing else could carry it: a message frame that overtook a
  separate bind would staple a classical commit the peer cannot apply, lacking the `apq_psk` that
  only the PQ half supplies.
- **The round keeps its `Upd` and its fold.** The bind IS the classical committing round, not an
  extra commit beside one, so it stages the routine proposal and folds the peer's approved one
  like any other commit.
- **It is affordable only because `Commit'` is PARTIAL.** Re-stapling is cheap because classical
  staples carry no PQ keys; a pathless PSK commit is a few hundred bytes. A.5's updatePath
  commits must never ride the staple — already their rule, and this is what gives it teeth.

**Why "the next classical commit" and not "the next send".** The attestation
`AppDataUpdate{t_epoch, pq_epoch}` rides both halves and is checked twice by the receiver: each
half pre-apply against that group's `context.epoch + 1`, and both post-apply against the groups'
actual epochs. Alice fixes those numbers before the PQ commit, so they hold only if nothing else
takes the epochs meanwhile. Hence two rules while a bind is owed:

1. **The next classical commit IS this bind.** A routine fold taking that epoch would leave
   `t_epoch` one behind, and Bob rejects the bind pre-apply — with Alice's PQ leaf already spent,
   which no retry can rebuild.
2. **No second PQ commit lands.** It would move `pq_epoch` out from under the same reservation.
   Starting the next round stays free: an EK, or an A.5 `Upd'`, commits nothing.

So PQ never holds up classical — non-committing rounds send ordinary frames throughout — while
classical may in principle hold up the PQ ratchet. In practice it does not: the peer proposes an
`Upd` on every frame, and folding one is exactly what makes a classical round commit.

### A.5 PQ re-key (granular) — the one updatePath commit, isolated from classical

> **Note on -02 conformance.** Draft -02 defines no *standalone* PQ-group commit:
> every PQ commit is one half of a simultaneous **FULL commit** (PQ + paired
> classical) with synchronized epoch bookkeeping. Germ's PQ re-key deliberately
> runs its one large updatePath commit in the PQ group **alone** (so the
> classical ratchet is not blocked on large ML-KEM updatePaths), which is an
> extension beyond -02 — but the round *ends* conformantly: the initiator's ack
> is an ordinary bind (a -02 FULL commit pair riding the message-frame staple as
> an `APQPrivateMessage`), whose `AppDataUpdate` reconciles the bumped
> `pq_epoch` in-round. The cross-injected `PSK(from …-PQ)` below is the TwoMLS
> PQ-to-PQ export between send groups, distinct from `apq_psk`. Like the
> classical ratchet (§Classical Ratchet), this cross-injection is event-driven:
> a re-key binds the opposite PQ send group only when it has advanced since the
> last binding, so a re-key that follows another with no intervening PQ commit
> from the peer carries no cross-party PSK (the leaf rotation still happens via
> the updatePath).
>
> **The round is `X → Y → bind`, like A.3 and A.4.** The proposal replaces the
> *proposer's* leaf (this is where the initiator's credential handoff rides);
> the full commit replaces the *committer's* leaf (this is where the responder's
> own leaf catches up to an already-canonical credential); the pathless ack
> signals receipt through the classical channel. One round re-keys ONE group —
> the turn alternation brings the other group's round next, at the same bytes
> per group as a two-in-one full commit, and no large frame is ever terminal.
>
> **A credential catch-up therefore takes two rounds.** After Alice's rotation,
> her own A.5 moves her leaf in [BSG-PQ] through her `Upd'`. Her leaf in
> [ASG-PQ] still lags, so Bob's next turn opens the reciprocal A.5 on [ASG-PQ],
> and Alice's responder `Commit'` carries her credential onto that leaf. Bob's
> `Upd'` in that round is a same-id refresh.

```mermaid
sequenceDiagram
    autonumber
    participant Alice
    participant Bob

    Note over Alice,Bob: Run on cadence, or to carry a credential the classical ratchet (A.2) has already<br/>canonicalized onto the PQ leaves (catch-up). The one updatePath commit runs<br/>in isolation on the PQ group so the classical ratchet is not blocked.

    Alice-)Bob: Upd'(Alice) proposal to update Alice's leaf in [BSG-PQ], side-band frame
    Bob-)Bob: Export PSK from [ASG-PQ]
    Bob-)Bob: [BSG-PQ] Commit'(Upd'(Alice)) with updatePath + PSK(from ASG-PQ) → pq_epoch++
    Note over Bob: The updatePath also replaces Bob's own leaf — his credential<br/>catch-up channel when a rotation has been canonicalized.
    Bob-)Alice: Commit' [BSG-PQ], side-band frame — re-sent until the ack answers it
    Alice-)Alice: Apply Commit' to [BSG-PQ]
    Alice-)Alice: Export S from [BSG-PQ] at its NEW epoch — deriving S proves the apply
    Alice-)Alice: [ASG-PQ] pathless partial commit importing S → pq_epoch++, classical half OWED
    Alice-)Bob: Ack rides Alice's next classical COMMIT as the APQPrivateMessage staple
    Bob-)Bob: Re-derives S from [BSG-PQ], applies both halves from the staple
    Note over Alice,Bob: The ack is a conformant FULL commit — its attestation reconciles the bumped<br/>pq_epoch in-round. Bob is now the initiator, and the next A.5 re-keys [ASG-PQ].
```
