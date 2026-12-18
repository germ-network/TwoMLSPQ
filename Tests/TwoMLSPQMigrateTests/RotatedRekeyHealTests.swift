import Foundation
import MLSCrypto
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import XCTest

// Testable only to read native own-leaf ids, which have no public accessor.
@testable import TwoMLSPQSession

// A stuck §A.5 rekey from frozen rows: a deployed Rust party (A) rotated its classical
// identity, its lagging send-PQ leaf opened §A.5 to catch up in the peer-committed PQ group,
// and the peer (B) migrates to native. A's recorded frames are replayed into B. Everything A
// does after consuming native output is done by A migrated to native. Alice's own send-PQ leaf
// moves only when she answers a round: once her own A.5 has landed, bob's reciprocal A.5 makes
// her the responder, and her Commit' carries her current credential
// (`pq_rekey_respond`'s `set_new_signing_identity`).

@available(macOS 26, iOS 26, *)
final class RotatedRekeyHealTests: XCTestCase {
	private typealias Corpus = FrozenCorpus
	private typealias Native = TwoMLSPQSession.TwoMLSSession

	private func restore(_ export: TwoMLSPQBinding.SessionMigrationExport) throws -> Native {
		try Native.restore(
			core: nil, checkpoint: try Corpus.mint(export).archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
	}

	// MARK: - HEAL: B folds A's rotation, then heals A's stuck A.5

	func testNativeBHealsRotatedRustAsStuckA5Rekey() throws {
		let capture = try Corpus.capture(self)
		let newAliceId = Data("rrh-alice-rotated".utf8)

		// Bob before he learns of alice's rotation, for the stale-history check below.
		let earlyBobExport = try Corpus.export(try capture.row("bob-early"))
		// Alice's original PQ key, before rotation swaps her whole identity (classical and PQ
		// together) to the new principal's.
		let originalAlicePQSignatureKey = try Corpus.export(try capture.row("alice-early"))
			.identity.pqSignatureKey
		XCTAssertNotEqual(
			originalAlicePQSignatureKey,
			try Corpus.export(try capture.row("alice")).identity.pqSignatureKey,
			"rotation swaps alice's PQ identity")

		// Bob migrates after folding alice's rotation and draining the incidental A.4.
		let lateBobExport = try Corpus.export(try capture.row("bob"))
		var nativeBob = try restore(lateBobExport)

		let frames = capture.frames(from: "alice")
		XCTAssertEqual(frames.count, 3)
		let opener = frames[0]
		XCTAssertEqual(opener.expected, "open-a5")
		try Corpus.open(opener.bytes, on: &nativeBob, expecting: "open-a5")

		// Alice's parked A.5 Upd', as the app would fetch it.
		let firstFetch = frames[1].bytes
		let classified = try nativeBob.openIncoming(firstFetch)
		XCTAssertEqual(classified?.kind, .pqSideBand(.rekeyUpd))

		// A resend after a simulated loss must be byte-identical.
		let secondFetch = frames[2].bytes
		XCTAssertEqual(firstFetch, secondFetch)

		// Stale-history check: a bob that never learned of alice's rotation (his
		// `authTheirs` from before it) refuses the announced id.
		var unawareExport = lateBobExport
		unawareExport.authTheirs = earlyBobExport.authTheirs
		var nativeBobUnaware = try restore(unawareExport)
		XCTAssertThrowsError(try nativeBobUnaware.pqRekeyRespond(secondFetch)) { error in
			XCTAssertEqual(
				error as? TwoMLSPQSession.TwoMLSError, .rekeyProposalRejected)
		}

		// A corrupted announcement (one flipped byte inside the announced id) fails closed.
		var corruptedPlaintext = try XCTUnwrap(classified?.frame)
		let announcedIdRange = try XCTUnwrap(corruptedPlaintext.firstRange(of: newAliceId))
		corruptedPlaintext[announcedIdRange.lowerBound] ^= 0xFF
		var nativeBobForCorrupted = try restore(lateBobExport)
		XCTAssertThrowsError(try nativeBobForCorrupted.pqRekeyRespond(corruptedPlaintext)) {
			error in
			XCTAssertEqual(error as? TwoMLSPQSession.TwoMLSError, .decryptionFailed)
		}

		// The real thing: bob heals alice's stuck rekey and reports her rotated credential.
		let sideBandResult = try nativeBob.pqRekeyRespond(secondFetch)
		XCTAssertEqual(sideBandResult.rotatedCredential, newAliceId)
	}

	// MARK: - CHARACTERIZATION: a rotation-before-bind mismatch never heals from the peer

	/// The deployed Rust engine binds A.3 with the current (post-rotation) principal's
	/// signing key, but the peer's send-PQ tree — built from the bootstrap KP frozen at
	/// `initiate()` — still records the original key for that leaf. The later A.5 Upd'
	/// never matches what the peer's tree has on record, and unlike the heal case above, no
	/// later classical fold reconciles it — this party heals only by migrating itself.
	func testNativeBNeverHealsRotationBeforeA3Bind() throws {
		let capture = try Corpus.capture(self)
		var nativeBob = try Corpus.native(capture, "bob")

		let frames = capture.frames(from: "alice")
		XCTAssertEqual(frames.count, 2)
		try Corpus.open(frames[0].bytes, on: &nativeBob, expecting: "open-a5")

		// Alice's parked, mis-signed Upd': bob refuses it, every time.
		let parkedUpd = frames[1].bytes
		XCTAssertThrowsError(try nativeBob.pqRekeyRespond(parkedUpd)) { error in
			XCTAssertEqual(error as? TwoMLSPQSession.TwoMLSError, .decryptionFailed)
		}
		XCTAssertThrowsError(try nativeBob.pqRekeyRespond(parkedUpd)) { error in
			XCTAssertEqual(error as? TwoMLSPQSession.TwoMLSError, .decryptionFailed)
		}

		// Both parties still talk: the classical groups are untouched.
		var nativeAlice = try Corpus.native(capture, "alice")
		try Corpus.say(&nativeBob, "bob-still-healthy", to: &nativeAlice)
		try Corpus.say(&nativeAlice, "alice-still-sends", to: &nativeBob)
	}

	// MARK: - C2: native defers its reciprocal until the rotated party's own A.5 lands

	/// The rotate-before-bind shape above, with bob migrated while he holds the turn.
	/// Alice's send-PQ leaf lags, but bob defers his reciprocal A.5 until alice's own A.5
	/// has landed, so his turn opens a plain A.4. Alice's own A.5 is mis-signed and heals
	/// only once she migrates. After that, bob's next turn opens the reciprocal, and alice's
	/// responder Commit' moves her send-PQ leaf to her rotated id.
	func testNativeBDefersItsReciprocalUntilRotatedAlicesOwnA5Lands() throws {
		let capture = try Corpus.capture(self)
		let newAliceId = Data("rrh2-alice-rotated".utf8)
		var nativeBob = try Corpus.native(capture, "bob")
		var nativeAlice = try Corpus.native(capture, "alice")
		XCTAssertTrue(nativeBob.myPQTurn)

		// Bob's turn opens a plain A.4, not the reciprocal.
		_ = try nativeBob.prepareToEncrypt()
		let bobOpener = try nativeBob.encrypt(Data("post-a3-opener".utf8))
		try Corpus.open(bobOpener.frame, on: &nativeAlice, expecting: "post-a3-opener")
		XCTAssertEqual(
			try nativeAlice.openIncoming(try XCTUnwrap(nativeBob.pqPendingOutbound()))?
				.kind,
			.pqSideBand(.ratchetEK), "the reciprocal is deferred")
		try drainBobsA4(&nativeBob, with: &nativeAlice)

		// Alice's mis-signed parked A.5 does not survive the migration: nothing to resend.
		XCTAssertNil(nativeAlice.pqPendingOutbound())
		_ = try nativeAlice.prepareToEncrypt()
		let healOpener = try nativeAlice.encrypt(Data("heal-open".utf8))
		try Corpus.open(healOpener.frame, on: &nativeBob, expecting: "heal-open")
		let heal = try nativeBob.pqRekeyRespond(
			try XCTUnwrap(nativeAlice.pqPendingOutbound()))
		XCTAssertEqual(heal.rotatedCredential, newAliceId)
		_ = try nativeAlice.pqRekeyApply(heal.frame)

		// Bind discharge: bob offers an Upd, alice folds and commits it.
		_ = try nativeBob.prepareToEncrypt()
		let bobUpd = try nativeBob.encrypt(Data("heal-bind-upd".utf8))
		let aliceOpened = try Corpus.open(bobUpd.frame, on: &nativeAlice)
		_ = try nativeAlice.queueProposal(digest: aliceOpened.queuedProposal.digest)
		XCTAssertTrue(try nativeAlice.prepareToEncrypt().didCommit)
		let aliceBindCommit = try nativeAlice.encrypt(Data("heal-bind-commit".utf8))
		try Corpus.open(aliceBindCommit.frame, on: &nativeBob)

		// Now bob's turn opens the reciprocal, and alice's responder Commit' moves her
		// send-PQ leaf to her rotated id.
		XCTAssertTrue(nativeBob.myPQTurn)
		XCTAssertNotEqual(try sendPQLeafID(of: nativeAlice), newAliceId)
		_ = try nativeBob.prepareToEncrypt()
		let reciprocalOpener = try nativeBob.encrypt(Data("reciprocal-open".utf8))
		try Corpus.open(reciprocalOpener.frame, on: &nativeAlice)
		let reciprocalUpd = try XCTUnwrap(nativeBob.pqPendingOutbound())
		XCTAssertEqual(
			try nativeAlice.openIncoming(reciprocalUpd)?.kind, .pqSideBand(.rekeyUpd))
		let reciprocal = try nativeAlice.pqRekeyRespond(reciprocalUpd)
		_ = try nativeBob.pqRekeyApply(reciprocal.frame)
		XCTAssertEqual(try sendPQLeafID(of: nativeAlice), newAliceId)
	}

	// MARK: - Native responder carries its own rotation onto its send-PQ leaf

	/// Bob migrates, then rotates natively, and alice's fold of that rotation opens her
	/// A.5 (her own send-PQ leaf lags her earlier rotation). Bob's responder Commit' carries
	/// his current credential, moving his lagging send-PQ leaf to his new id, and alice's
	/// `pqRekeyApply` accepts a Commit' whose committer path leaf changes id.
	func testMigratedNativeResponderCarriesItsRotatedIdToPeer() throws {
		let capture = try Corpus.capture(
			self, was: "testMigratedNativeResponderCarriesItsRotatedIdToRust")
		let aliceRotated = Data("rrh-alice-rotated".utf8)
		var nativeBob = try Corpus.native(capture, "bob")
		var nativeAlice = try Corpus.native(capture, "alice")
		XCTAssertTrue(nativeAlice.myPQTurn)
		let bobOriginal = nativeBob.myPrincipalState.clientID

		// Bob rotates; alice folds it.
		let bobRotated = Data("rrh-bob-rotated".utf8)
		_ = try nativeBob.prepareToEncrypt(rotating: bobRotated)
		let bobOffer = try nativeBob.encrypt(Data("bob-rotate".utf8))
		let aliceGot = try Corpus.open(bobOffer.frame, on: &nativeAlice)
		_ = try nativeAlice.queueProposal(digest: aliceGot.queuedProposal.digest)
		XCTAssertTrue(try nativeAlice.prepareToEncrypt().didCommit)
		let aliceFold = try nativeAlice.encrypt(Data("alice-fold".utf8))
		try Corpus.open(aliceFold.frame, on: &nativeBob)
		XCTAssertEqual(nativeBob.myPrincipalState, .sync(bobRotated))

		// Alice's fold opened her A.5 Upd'. Bob's send-PQ leaf still presents his original id
		// until he answers it.
		let upd = try XCTUnwrap(nativeAlice.pqPendingOutbound())
		XCTAssertEqual(try nativeBob.openIncoming(upd)?.kind, .pqSideBand(.rekeyUpd))
		XCTAssertEqual(try sendPQLeafID(of: nativeBob), bobOriginal)

		let response = try nativeBob.pqRekeyRespond(upd)
		XCTAssertEqual(response.rotatedCredential, aliceRotated)
		XCTAssertEqual(try sendPQLeafID(of: nativeBob), bobRotated)
		_ = try nativeAlice.pqRekeyApply(response.frame)
	}

	// MARK: - Rotated non-dedicated native opener announces its id to a responder

	/// Bob migrates and rotates c0 -> c1 natively. c0 is known to alice only through her
	/// history of bob's ids, not an A.3 pin. Bob's own A.5 then moves his lagging recv-PQ leaf
	/// c0 -> c1 and announces c1, and alice's responder accepts it. This is the
	/// plain-rotation twin of the born-dedicated I -> D announce.
	func testMigratedRotatedOpenerAnnouncesItsIdToResponder() throws {
		let capture = try Corpus.capture(
			self, was: "testMigratedRotatedOpenerAnnouncesItsIdToRustResponder")
		var nativeBob = try Corpus.native(capture, "bob")
		var nativeAlice = try Corpus.native(capture, "alice")
		let c0 = nativeBob.myPrincipalState.clientID
		XCTAssertEqual(try recvPQLeafID(of: nativeBob), c0)

		let c1 = Data("rrh-bob-c1".utf8)
		_ = try nativeBob.prepareToEncrypt(rotating: c1)
		let bobOffer = try nativeBob.encrypt(Data("bob-rotate".utf8))
		let aliceGot = try Corpus.open(bobOffer.frame, on: &nativeAlice)
		_ = try nativeAlice.queueProposal(digest: aliceGot.queuedProposal.digest)
		XCTAssertTrue(try nativeAlice.prepareToEncrypt().didCommit)
		let aliceFold = try nativeAlice.encrypt(Data("alice-fold".utf8))
		try Corpus.open(aliceFold.frame, on: &nativeBob)
		XCTAssertEqual(nativeBob.myPrincipalState, .sync(c1))

		// Drain the incidental A.4 each way so bob holds the turn again, with his recv-PQ leaf
		// still lagging c0.
		try drainBobsA4(&nativeBob, with: &nativeAlice)
		try drainAlicesA4(&nativeAlice, with: &nativeBob)
		XCTAssertEqual(try recvPQLeafID(of: nativeBob), c0, "the recv-PQ leaf lags")

		// Bob's A.5 moves the lagging leaf and announces c1.
		XCTAssertTrue(nativeBob.myPQTurn)
		let begin = try nativeBob.pqRekeyBegin()
		let responded = try nativeAlice.pqRekeyRespond(begin.frame)
		XCTAssertEqual(responded.rotatedCredential, c1)
		_ = try nativeBob.pqRekeyApply(responded.frame)
		XCTAssertEqual(try recvPQLeafID(of: nativeBob), c1)

		// Bind discharge: alice offers an Upd, bob folds and commits it.
		_ = try nativeAlice.prepareToEncrypt()
		let aliceUpd = try nativeAlice.encrypt(Data("a5-bind-upd".utf8))
		let bobDecrypted = try Corpus.open(aliceUpd.frame, on: &nativeBob)
		_ = try nativeBob.queueProposal(digest: bobDecrypted.queuedProposal.digest)
		XCTAssertTrue(try nativeBob.prepareToEncrypt().didCommit)
		let bobCommit = try nativeBob.encrypt(Data("a5-bind-commit".utf8))
		try Corpus.open(bobCommit.frame, on: &nativeAlice, expecting: "a5-bind-commit")

		try Corpus.say(&nativeAlice, "post-a5-alice", to: &nativeBob)
	}

	// MARK: - Helpers

	/// Bob's parked A.4: alice answers, bob binds, and alice's Upd folded by bob discharges
	/// the bind, passing the turn to alice.
	private func drainBobsA4(_ bob: inout Native, with alice: inout Native) throws {
		let ek = try XCTUnwrap(bob.pqPendingOutbound())
		let ct = try alice.pqRatchetRespond(ek)
		_ = try bob.pqRatchetBind(ct.frame)
		_ = try alice.prepareToEncrypt()
		let aliceUpd = try alice.encrypt(Data("a4-bind-upd".utf8))
		let opened = try Corpus.open(aliceUpd.frame, on: &bob)
		_ = try bob.queueProposal(digest: opened.queuedProposal.digest)
		XCTAssertTrue(try bob.prepareToEncrypt().didCommit)
		let bobCommit = try bob.encrypt(Data("a4-bind-commit".utf8))
		try Corpus.open(bobCommit.frame, on: &alice)
		XCTAssertTrue(alice.myPQTurn)
	}

	/// Alice's A.4 on her next send: bob answers, alice binds, and bob's Upd folded by alice
	/// discharges the bind, passing the turn back to bob.
	private func drainAlicesA4(_ alice: inout Native, with bob: inout Native) throws {
		_ = try alice.prepareToEncrypt()
		let aliceMsg = try alice.encrypt(Data("a4-open".utf8))
		try Corpus.open(aliceMsg.frame, on: &bob)
		let ek = try XCTUnwrap(alice.pqPendingOutbound())
		let ct = try bob.pqRatchetRespond(ek)
		_ = try alice.pqRatchetBind(ct.frame)
		_ = try bob.prepareToEncrypt()
		let bobUpd = try bob.encrypt(Data("a4-bind-upd".utf8))
		let offered = try Corpus.open(bobUpd.frame, on: &alice)
		_ = try alice.queueProposal(digest: offered.queuedProposal.digest)
		XCTAssertTrue(try alice.prepareToEncrypt().didCommit)
		let aliceCommit = try alice.encrypt(Data("a4-bind-commit".utf8))
		try Corpus.open(aliceCommit.frame, on: &bob)
		XCTAssertTrue(bob.myPQTurn)
	}

	private func recvPQLeafID(of session: Native) throws -> Data {
		let group = try XCTUnwrap(session.recvGroup?.pq)
		return try TwoMLSPQSession.basicIdentifier(
			Native.ownLeaf(of: group).credential)
	}

	private func sendPQLeafID(of session: Native) throws -> Data {
		let group = try XCTUnwrap(session.sendGroup?.pq)
		return try TwoMLSPQSession.basicIdentifier(
			Native.ownLeaf(of: group).credential)
	}
}
