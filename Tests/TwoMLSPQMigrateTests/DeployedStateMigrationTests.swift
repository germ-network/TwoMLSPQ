import Foundation
import MLSCrypto
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import TwoMLSPQSession
import XCTest

// `leafKeys`/`deployedState` cases the mapper's core round-trip suites don't otherwise cover,
// run from frozen rows: a rotate-before-bind mis-signed A.5 wedge, a two-rotation session, and
// the own-offer window end to end. Companion to `SessionMigrationTests` and
// `RotatedRekeyHealTests`.

@available(macOS 26, iOS 26, *)
final class DeployedStateMigrationTests: XCTestCase {
	private typealias Corpus = FrozenCorpus
	private typealias Native = TwoMLSPQSession.TwoMLSSession

	private let dedicatedId = Data("bd-bob-dedicated".utf8)

	// MARK: - Rotate-before-bind: a mis-signed A.5 parks, then drops at import

	/// Alice rotated D -> N before her A.3 bind, so her self-driven A.5 Upd' is mis-signed
	/// — framed with N against a leaf the peer's tree still has on record as D. Export must
	/// carry the parked round. Native import drops it, and alice's next send re-drives the
	/// catch-up, signed with D's carried key, which the peer accepts.
	func testRotateBeforeBindWedgeDropsAtImportAndSelfDrivesTheCatchUp() throws {
		let capture = try Corpus.capture(self)
		let newAliceId = Data("rbb-alice-rotated".utf8)
		let export = try Corpus.export(try capture.row("alice"))
		guard case .rekeyInitiated = export.pqInflight else {
			XCTFail(
				"expected a parked rekey-initiated round, got "
					+ "\(String(describing: export.pqInflight))")
			return
		}
		let recvPQCurrent = try XCTUnwrap(export.leafKeys.recvPq.current)
		// D's PQ key, recorded when alice's pre-rotation identity was still live.
		XCTAssertEqual(
			recvPQCurrent.signatureKey,
			Data(base64Encoded: "HrBIF7t6v1ieyOkf5BjfaYJVBaORQiF4n3V7rogI6mY="),
			"recv-PQ's own leaf still presents the pre-rotation identity D, not N")
		XCTAssertNotEqual(recvPQCurrent.signatureKey, export.identity.pqSignatureKey)

		// The export may carry an own-offer window too (recv-classical has un-folded
		// self-proposals), irrelevant here: take only the archive.
		var nativeAlice = try Native.restore(
			core: nil, checkpoint: try Corpus.mint(export).archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		var nativeBob = try Corpus.native(capture, "bob")

		// The parked Upd' is DROPPED at import: nothing outstanding to resend.
		XCTAssertNil(
			nativeAlice.pqPendingOutbound(),
			"no pending side-band should survive import")

		// Her recv-PQ leaf still presents D, so once the PQ turn is hers, her next send
		// re-opens the A.5: the Upd' moves D -> N under D's carried key and announces N.
		XCTAssertTrue(nativeAlice.myPQTurn)
		_ = try nativeAlice.prepareToEncrypt()
		let followUp = try nativeAlice.encrypt(Data("post-restore-a5".utf8))
		try Corpus.open(followUp.frame, on: &nativeBob, expecting: "post-restore-a5")
		let updLeg = try XCTUnwrap(nativeAlice.pqPendingOutbound())
		XCTAssertEqual(try nativeBob.openIncoming(updLeg)?.kind, .pqSideBand(.rekeyUpd))
		let responded = try nativeBob.pqRekeyRespond(updLeg)
		XCTAssertEqual(responded.rotatedCredential, newAliceId)
		_ = try nativeAlice.pqRekeyApply(responded.frame)

		// Bind discharge: bob offers an Upd, alice (the binder) folds and commits it.
		_ = try nativeBob.prepareToEncrypt()
		let bobUpd = try nativeBob.encrypt(Data("heal-bind-upd".utf8))
		let aliceOpened = try Corpus.open(bobUpd.frame, on: &nativeAlice)
		_ = try nativeAlice.queueProposal(digest: aliceOpened.queuedProposal.digest)
		XCTAssertTrue(try nativeAlice.prepareToEncrypt().didCommit)
		let aliceCommit = try nativeAlice.encrypt(Data("heal-bind-commit".utf8))
		try Corpus.open(aliceCommit.frame, on: &nativeBob, expecting: "heal-bind-commit")

		// Healed: with the turn, bob opens his next PQ round, and alice answers it.
		XCTAssertTrue(nativeBob.myPQTurn)
		_ = try nativeBob.prepareToEncrypt()
		let postHeal = try nativeBob.encrypt(Data("post-heal".utf8))
		try Corpus.open(postHeal.frame, on: &nativeAlice, expecting: "post-heal")
		let leg = try XCTUnwrap(nativeBob.pqPendingOutbound())
		switch try nativeAlice.openIncoming(leg)?.kind {
		case .pqSideBand(.ratchetEK):
			XCTAssertNoThrow(try nativeAlice.pqRatchetRespond(leg))
		case .pqSideBand(.rekeyUpd):
			XCTAssertNoThrow(try nativeAlice.pqRekeyRespond(leg))
		case let other:
			XCTFail("expected a PQ round-opening leg, got \(String(describing: other))")
		}
	}

	// MARK: - Two rotations: each PQ group's `current` is its own presented key

	/// Alice rotated id0 -> id1 through a completed A.5 (recv-PQ converges to id1, send-PQ,
	/// never a round's RESPONDER here, still lags id0), then id1 -> id2 purely classically
	/// with no A.5 at all — each PQ group's `current` must equal the key it's actually
	/// presenting.
	func testTwoRotationsEachPQGroupCurrentIsItsPresentedKey() throws {
		let capture = try Corpus.capture(self)
		let id2 = Data("two-rot-id2".utf8)
		let export = try Corpus.export(try capture.row("alice"))

		// send-PQ still lags id0 — it was never the RESPONDER of any round.
		let sendPQ = export.leafKeys.sendPq
		let sendCurrent = try XCTUnwrap(sendPQ.current)
		// id0's PQ key, recorded when alice's identity was still id0.
		let id0PQSignatureKey = try XCTUnwrap(
			Data(base64Encoded: "xn0Cm9DSrsDm/ESgMvSXhnRcvrk7QnXVhXlbwnd7p2k="))
		XCTAssertEqual(
			sendCurrent.signatureKey, id0PQSignatureKey,
			"send-PQ must still present id0, not the current identity")
		XCTAssertNotEqual(sendCurrent.signatureKey, export.identity.pqSignatureKey)
		let sendCatchUp = try XCTUnwrap(sendPQ.pending.first { $0.target == id2 })
		XCTAssertEqual(sendCatchUp.key.signatureKey, export.identity.pqSignatureKey)

		// recv-PQ converged to id1 via the completed A.5, but now also lags id2.
		let recvPQ = export.leafKeys.recvPq
		let recvCurrent = try XCTUnwrap(recvPQ.current)
		XCTAssertNotEqual(
			recvCurrent.signatureKey, id0PQSignatureKey,
			"recv-PQ must have converged off id0 via the completed A.5")
		let recvCatchUp = try XCTUnwrap(recvPQ.pending.first { $0.target == id2 })
		XCTAssertEqual(recvCatchUp.key.signatureKey, export.identity.pqSignatureKey)

		// The mint's own `validateLeafKeys` independently re-checks that every EXISTING
		// group's `current` equals what its leaf actually presents, so a successful
		// restore is itself the proof.
		var nativeAlice = try Native.restore(
			core: nil, checkpoint: try Corpus.mint(export).archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		var nativeBob = try Corpus.native(capture, "bob")

		// Messaging works both ways.
		let inbound = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(inbound.expected, "bob-to-migrated-alice")
		try Corpus.open(inbound.bytes, on: &nativeAlice, expecting: inbound.expected)
		try Corpus.say(&nativeAlice, "migrated-alice-to-bob", to: &nativeBob)
	}

	// MARK: - The own-offer window end to end

	/// Alice re-proposed the same rotation candidate three times, never letting bob fold
	/// any of them, then migrates at rest (nothing framed, so recency is unrecoverable —
	/// all three offers are window candidates, plus one baseline same-identity refresh
	/// the establishment already leaves cached). Bob folded the OLDEST offer, out of order
	/// relative to alice's current: native import must resolve it via the window blob, not
	/// the framed entry.
	func testOwnOfferWindowLetsBobFoldAnOlderOfferAfterAliceMigrates() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("alice"))
		let window = try XCTUnwrap(
			export.deployedState?.ownOffers, "expected an outstanding own-offer window")
		XCTAssertEqual(window.offers.count, 4)

		let minted = try Corpus.mint(export)
		let mintedWindow = try XCTUnwrap(
			minted.ownOfferWindow, "the mint must return the window blob alongside it")
		var nativeAlice = try Native.restore(
			core: nil, checkpoint: minted.archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)

		let foldFrame = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(foldFrame.expected, "fold-older")

		// Without the blob `processIncoming` throws `.ownOfferWindowRequired` — her framed
		// `stagedUpdates` only carries offer #3, not the ref bob's commit names. Retryable:
		// a separate copy proves nothing changed.
		var nativeAliceRetry = nativeAlice
		XCTAssertThrowsError(try nativeAliceRetry.processIncoming(foldFrame.bytes)) {
			error in
			XCTAssertEqual(
				error as? TwoMLSPQSession.TwoMLSError, .ownOfferWindowRequired)
		}

		let result = try nativeAlice.processIncoming(
			foldFrame.bytes, ownOfferWindow: mintedWindow.archive)
		guard case .decrypted(let decrypted) = result else {
			XCTFail("expected a decrypted application frame, got \(result)")
			return
		}
		XCTAssertEqual(decrypted.applicationMessage, Data("fold-older".utf8))
		XCTAssertTrue(decrypted.didApplyRemoteCommit)
	}

	/// A real same-id candidate (K′) offer must survive the export window alongside a
	/// plain same-key refresh the establishment already leaves cached — proving it's
	/// genuinely in the window, not just in `pending[mine.current]` where the refresh
	/// could otherwise have evicted it.
	func testOwnOfferWindowKeepsSameIdCandidateOfferPastAPlainRefresh() throws {
		let capture = try Corpus.capture(self)
		let ownId = Data("dsm-alice".utf8)
		let export = try Corpus.export(try capture.row("alice"))
		let recvEntry = try XCTUnwrap(
			export.leafKeys.recvClassical.pending.first { $0.target == ownId })
		let window = try XCTUnwrap(
			export.deployedState?.ownOffers, "expected an outstanding own-offer window")
		// `proposalRef` (mls-rs's reference) and a peer's independently computed SHA-256
		// digest are different identifiers for the same proposal and can't be compared
		// directly — the window count plus the downstream fold are the real proof.
		XCTAssertEqual(
			window.offers.count, 2,
			"the K′ offer and the establishment's baseline refresh, matching "
				+ "pending[mine.current] (\(recvEntry.key.signatureKey))")

		let minted = try Corpus.mint(export)
		let mintedWindow = try XCTUnwrap(
			minted.ownOfferWindow, "the mint must return the window blob alongside it")
		var nativeAlice = try Native.restore(
			core: nil, checkpoint: minted.archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)

		let foldFrame = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(foldFrame.expected, "fold-k-prime")

		// First attempt, no window blob, must throw.
		var nativeAliceRetry = nativeAlice
		XCTAssertThrowsError(try nativeAliceRetry.processIncoming(foldFrame.bytes)) {
			error in
			XCTAssertEqual(
				error as? TwoMLSPQSession.TwoMLSError, .ownOfferWindowRequired)
		}

		// The retry with the blob succeeds — the K′ offer really is in the window.
		let result = try nativeAlice.processIncoming(
			foldFrame.bytes, ownOfferWindow: mintedWindow.archive)
		guard case .decrypted(let decrypted) = result else {
			XCTFail("expected a decrypted application frame, got \(result)")
			return
		}
		XCTAssertEqual(decrypted.applicationMessage, Data("fold-k-prime".utf8))
		XCTAssertTrue(decrypted.didApplyRemoteCommit)
	}

	// MARK: - Same-id candidate coverage

	/// Bob repeatedly re-proposed his own dedicated id with a fresh same-id candidate key,
	/// never folded by alice — `recv_classical`'s pending set must collapse every
	/// re-proposal of the same target to one entry, not grow with the call count.
	func testBornDedicatedRepeatedSameIdCandidateFramesCollapseToOnePendingEntry() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("bob"))
		let forDedicated = export.leafKeys.recvClassical.pending.filter {
			$0.target == dedicatedId
		}
		XCTAssertEqual(
			forDedicated.count, 1,
			"N re-proposals of the same target must collapse to one pending entry")
		try mintAndRestore(export)
	}

	/// Bob has both a real identity-signed catch-up offer and a same-id K′-signed
	/// candidate outstanding for his own dedicated id — the identity's own key must win
	/// `recv_classical`'s pending entry.
	func testBornDedicatedMixedIdentityAndCandidateOffersPreferTheIdentityKey() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("bob"))
		let recvEntry = try XCTUnwrap(
			export.leafKeys.recvClassical.pending.first { $0.target == dedicatedId })
		XCTAssertEqual(
			recvEntry.key.signatureKey, export.identity.signatureKey,
			"the identity's key must win when both a real identity offer and a same-id "
				+ "candidate are outstanding")
		try mintAndRestore(export)
	}

	/// A same-id candidate's real K′ offer at rest (the mandatory handoff), then an
	/// identity-signed catch-up left FRAMED (`prepareToEncrypt`, not `encrypt`ed) — the
	/// framed entry must win `recv_classical`'s pending entry, and the mint must still
	/// accept the archive even though the K′ offer stays in the window despite losing here
	/// (mint independently re-checks every window offer against current/pending).
	func testBornDedicatedFramedIdentityCatchupDropsTheRealSameIdCandidateOffer() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("bob"))
		let recvEntry = try XCTUnwrap(
			export.leafKeys.recvClassical.pending.first { $0.target == dedicatedId })
		XCTAssertEqual(
			recvEntry.key.signatureKey, export.identity.signatureKey,
			"the framed identity-signed catch-up wins mine.current's pending entry")
		try mintAndRestore(export)
	}

	/// A real identity-signed catch-up at rest, then the same-id candidate's own
	/// re-proposal left FRAMED — the framed entry (it rides the snapshot, not the window)
	/// must win `recv_classical`'s pending entry even with a real identity offer also
	/// outstanding, and the mint must still accept the archive.
	func testBornDedicatedFramedSameIdCandidateWinsOverARealIdentityCatchup() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("bob"))
		let recvEntry = try XCTUnwrap(
			export.leafKeys.recvClassical.pending.first { $0.target == dedicatedId })
		XCTAssertNotEqual(
			recvEntry.key.signatureKey, export.identity.signatureKey,
			"the framed same-id candidate offer must win over a real identity-signed "
				+ "catch-up, not the identity's key")
		try mintAndRestore(export)
	}

	/// A framed entry can go stale without ever being cleared: bob folded and committed
	/// offer-1 while alice's offer-2 stayed framed, unencrypted, so her recv-classical
	/// epoch advanced with the stale offer-2 still in pending-proposal bookkeeping.
	/// Folding offer-1 also canonicalized id1 as alice's principal, abandoning id2's
	/// candidacy — `recvClassical.pending` ends up empty, yet export, restore, and a
	/// subsequent send must all still succeed.
	func testStaleFramedEntrySurvivesExportHarmlessly() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("alice"))
		XCTAssertTrue(
			export.leafKeys.recvClassical.pending.isEmpty,
			"id1's canonicalization abandons id2's own candidacy along with it")
		var nativeAlice = try Native.restore(
			core: nil, checkpoint: try Corpus.mint(export).archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		var nativeBob = try Corpus.native(capture, "bob")

		// A subsequent native send must still work.
		try Corpus.say(&nativeAlice, "post-restore", to: &nativeBob)
	}

	private func mintAndRestore(_ export: SessionMigrationExport) throws {
		XCTAssertNoThrow(
			try Native.restore(
				core: nil, checkpoint: try Corpus.mint(export).archive,
				classicalProvider: Corpus.classicalProvider,
				pqProvider: Corpus.pqProvider))
	}
}
