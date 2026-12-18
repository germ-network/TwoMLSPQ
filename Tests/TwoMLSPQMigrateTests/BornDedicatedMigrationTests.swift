import CryptoKit
import Foundation
import MLSCrypto
import SecretBytes
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import TwoMLSPQSession
import XCTest

// Contract 26 (born-dedicated) migration from frozen rows: the ACCEPTOR's `migrationExport()` is
// minted into a native archive and keeps messaging and committing, in both directions, and
// survives a native re-archive/restore. The initiator's row is migrated to the native engine
// too, so every exchange here runs native to native. Companion to `SessionMigrationTests`.

@available(macOS 26, iOS 26, *)
final class BornDedicatedMigrationTests: XCTestCase {
	private typealias Corpus = FrozenCorpus
	private typealias Native = TwoMLSPQSession.TwoMLSSession

	private let dedicatedId = Data("bd-bob-dedicated".utf8)
	private let invitationId = Data("bd-bob-invitation".utf8)

	// MARK: - Migrate the born-dedicated ACCEPTOR to native

	func testMigratedBornDedicatedAcceptorKeepsMessagingAndCommittingWithMigratedPeer() throws {
		let capture = try Corpus.capture(
			self,
			was:
				"testMigratedBornDedicatedAcceptorKeepsMessagingAndCommittingWithRustPeer"
		)
		let export = try Corpus.export(try capture.row("bob"))
		XCTAssertNotNil(export.pqLeafCustody, "the recv-PQ leaf never catches up in Rust")
		XCTAssertEqual(export.pqLeafCustody?.clientId, invitationId)
		XCTAssertFalse(export.owesEstablishmentEnvelope)
		XCTAssertFalse(export.initiated)

		let archive = try Corpus.mint(export).archive
		var nativeBob = try Native.restore(
			core: nil, checkpoint: archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		var nativeAlice = try Corpus.native(capture, "alice")

		for frame in capture.frames(from: "alice") {
			try Corpus.open(frame.bytes, on: &nativeBob, expecting: frame.expected)
		}
		try Corpus.say(&nativeBob, "native-bob-to-alice", to: &nativeAlice)

		// One committing round each way. (i) alice folds bob's Upd.
		_ = try nativeBob.prepareToEncrypt()
		let bobUpdFrame = try nativeBob.encrypt(Data("bob-upd".utf8))
		let aliceOffered = try Corpus.open(bobUpdFrame.frame, on: &nativeAlice)
		_ = try nativeAlice.queueProposal(digest: aliceOffered.queuedProposal.digest)
		XCTAssertTrue(
			try nativeAlice.prepareToEncrypt().didCommit,
			"alice's fold of bob's Upd should commit")
		let aliceCommitFrame = try nativeAlice.encrypt(Data("alice-commit".utf8))
		let bobCommitDecrypted = try Corpus.open(
			aliceCommitFrame.frame, on: &nativeBob, expecting: "alice-commit")
		XCTAssertTrue(
			bobCommitDecrypted.didApplyRemoteCommit,
			"bob should see alice's remote commit applied")

		// (ii) bob folds alice's Upd.
		_ = try nativeAlice.prepareToEncrypt()
		let aliceUpdFrame = try nativeAlice.encrypt(Data("alice-upd".utf8))
		let bobDecrypted = try Corpus.open(aliceUpdFrame.frame, on: &nativeBob)
		_ = try nativeBob.queueProposal(digest: bobDecrypted.queuedProposal.digest)
		XCTAssertTrue(
			try nativeBob.prepareToEncrypt().didCommit,
			"bob's fold of alice's Upd should commit")
		let bobCommitFrame = try nativeBob.encrypt(Data("bob-commit".utf8))
		try Corpus.open(bobCommitFrame.frame, on: &nativeAlice, expecting: "bob-commit")

		// Re-archive by pairing the original `.checkpoint` mint with the `.core` `StateUpdate`
		// that `encrypt()` returns on every send (`makeSessionArchive` itself is `internal`,
		// unreachable from here). `encrypt` never touches the PQ tree, so that checkpoint
		// still applies unchanged.
		try Corpus.say(&nativeAlice, "alice-to-bob-2", to: &nativeBob)
		let latestCore = try Corpus.say(&nativeBob, "bob-to-alice-2", to: &nativeAlice)

		var restoredBob = try Native.restore(
			core: latestCore, checkpoint: archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		try Corpus.say(&nativeAlice, "alice-to-restored-bob", to: &restoredBob)
		try Corpus.say(&restoredBob, "restored-bob-to-alice", to: &nativeAlice)
	}

	// MARK: - Exercise the exported PQ custody key via an A.5 catch-up

	/// A.2/A.4 never sign in recv.pq, so this A.5 round (native bob as initiator) is the only
	/// path that exercises the custodied PQ signing key, via `pqRekeyBegin`'s Update into
	/// `recvGroup.pq`. That leaf still presents the invitation id, so the Update also catches
	/// it up to bob's dedicated id and announces it.
	func testMigratedAcceptorSignsWithCustodiedPQKeyDuringA5Rekey() throws {
		let capture = try Corpus.capture(self)
		var nativeBob = try Corpus.native(capture, "bob")
		var nativeAlice = try Corpus.native(capture, "alice")

		// Preconditions `pqRekeyBegin` requires: bob holds the PQ turn (the bootstrap
		// discharge just passed it to him) and nothing else is mid-flight.
		XCTAssertTrue(nativeBob.myPQTurn)

		// Bob (turn holder) begins the round: an Upd' signed with the custodied key.
		let begin = try nativeBob.pqRekeyBegin()
		let responded = try nativeAlice.pqRekeyRespond(begin.frame)
		XCTAssertEqual(
			responded.rotatedCredential, dedicatedId,
			"bob's Upd' announces the dedicated id his recv-PQ leaf catches up to")

		// Bob applies alice's Commit' and owes the classical bind.
		_ = try nativeBob.pqRekeyApply(responded.frame)

		// Bind discharge: alice offers an Upd, bob (the binder) folds + commits it.
		_ = try nativeAlice.prepareToEncrypt()
		let aliceUpdFrame = try nativeAlice.encrypt(Data("a5-bind-upd".utf8))
		let bobDecrypted = try Corpus.open(aliceUpdFrame.frame, on: &nativeBob)
		_ = try nativeBob.queueProposal(digest: bobDecrypted.queuedProposal.digest)
		XCTAssertTrue(
			try nativeBob.prepareToEncrypt().didCommit,
			"the bind discharge needs a committing round")
		let bobCommitFrame = try nativeBob.encrypt(Data("a5-bind-commit".utf8))
		try Corpus.open(bobCommitFrame.frame, on: &nativeAlice, expecting: "a5-bind-commit")

		try Corpus.say(&nativeAlice, "post-a5-alice", to: &nativeBob)
		try Corpus.say(&nativeBob, "post-a5-bob", to: &nativeAlice)
	}

	// MARK: - No catch-up A.5 until the peer folds the catch-up offer

	/// A deployed host that never folds a born-dedicated acceptor's catch-up offers (book
	/// anomaly 3) leaves alice knowing bob only by the invitation id, so she would never
	/// accept a catch-up A.5 moving I -> D. Bob keeps ratcheting A.4 until alice folds his
	/// catch-up offer. His next turn then opens the catch-up, and alice accepts it,
	/// announcing D.
	func testMigratedAcceptorRatchetsA4UntilPeerFoldsItsCatchUp() throws {
		let capture = try Corpus.capture(
			self, was: "testMigratedAcceptorRatchetsA4UntilRustFoldsItsCatchUp")
		var nativeBob = try Corpus.native(capture, "bob")
		var nativeAlice = try Corpus.native(capture, "alice")
		XCTAssertTrue(nativeBob.myPQTurn)

		// Two full PQ cycles while alice never folds: every turn of bob's opens an A.4.
		for cycle in 0..<2 {
			let leg = try bobOpensTurn(&nativeBob, to: &nativeAlice)
			XCTAssertEqual(
				try nativeAlice.openIncoming(leg)?.kind, .pqSideBand(.ratchetEK),
				"cycle \(cycle): no catch-up A.5 before alice folds")
			try completeBobsA4(leg, &nativeBob, with: &nativeAlice)
			try completeAlicesA4(
				&nativeAlice, with: &nativeBob, foldingBobsOffer: false)
		}

		// Alice folds bob's catch-up offer at her next discharge, and bob's next turn opens
		// the catch-up.
		let leg = try bobOpensTurn(&nativeBob, to: &nativeAlice)
		try completeBobsA4(leg, &nativeBob, with: &nativeAlice)
		try completeAlicesA4(&nativeAlice, with: &nativeBob, foldingBobsOffer: true)
		let catchUp = try bobOpensTurn(&nativeBob, to: &nativeAlice)
		XCTAssertEqual(try nativeAlice.openIncoming(catchUp)?.kind, .pqSideBand(.rekeyUpd))
		let responded = try nativeAlice.pqRekeyRespond(catchUp)
		XCTAssertEqual(responded.rotatedCredential, dedicatedId)
		_ = try nativeBob.pqRekeyApply(responded.frame)
	}

	// MARK: Mutations

	/// Nulling `pqLeafCustody` doesn't break the mint: `leafKeys` is authoritative for key
	/// resolution and independently carries the acceptor's recv-PQ custody. Contrast
	/// `testFlippedPQLeafCustodySigningKeyThrowsArchiveInvalid`, where a present but wrong
	/// `pqLeafCustody` still fails its own derive-check.
	func testNilPQLeafCustodyNoLongerBreaksTheMint() throws {
		let capture = try Corpus.capture(self)
		var export = try Corpus.export(try capture.row("bob"))
		export.pqLeafCustody = nil
		XCTAssertNoThrow(try Corpus.mint(export))
	}

	func testFlippedPQLeafCustodySigningKeyThrowsArchiveInvalid() throws {
		let capture = try Corpus.capture(self)
		var export = try Corpus.export(try capture.row("bob"))
		export.pqLeafCustody?.pqSigningKey[0] ^= 0xFF
		XCTAssertThrowsError(try Corpus.mint(export)) { error in
			XCTAssertEqual(error as? TwoMLSPQSession.TwoMLSError, .archiveInvalid)
		}
	}

	// MARK: Pre-convergence: mints and drives a native session too
	//
	// A born-dedicated acceptor that hasn't installed its establishment envelope, or has
	// installed but not yet converged, still exports cleanly (`owesEstablishmentEnvelope`
	// reports the pre-install case; the custody search resolves whatever each leaf currently
	// presents). These tests mint, restore natively, and keep driving the same protocol
	// steps the pair would take next.

	func testPreInstallBobExportNowSucceeds() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("bob"))
		XCTAssertTrue(export.owesEstablishmentEnvelope)
		var nativeBob = try Native.restore(
			core: nil, checkpoint: try Corpus.mint(export).archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		var nativeAlice = try Corpus.native(capture, "alice")

		// Bob owed his contract-26 handoff pre-migration; native enforces the same
		// non-emittable gate, so install it before anything can send.
		let signedEnvelope = Data("bd-signed-establishment-delegation".utf8)
		_ = try nativeBob.installEstablishmentEnvelope(signedEnvelope)

		// Bob's first frame carries the `0x0B` handoff staple, so alice pauses on it. She
		// approves it out of band and joins in the same call.
		_ = try nativeBob.prepareToEncrypt()
		let firstFrame = try nativeBob.encrypt(Data("bob-first".utf8))
		guard
			case .pendingEstablishment(let pending) = try nativeAlice.processIncoming(
				firstFrame.frame)
		else {
			return XCTFail("expected alice to pause on the establishment handoff")
		}
		XCTAssertEqual(pending.envelope, signedEnvelope)
		let resumed = try nativeAlice.processIncomingApproved(
			firstFrame.frame,
			approvedEnvelopeDigest: Data(SHA256.hash(data: pending.envelope)),
			approvedWelcomeDigest: Data(SHA256.hash(data: pending.welcome)),
			expectedCreator: dedicatedId)
		guard case .decrypted(let first) = resumed else {
			return XCTFail("expected a decrypted application frame, got \(resumed)")
		}
		XCTAssertEqual(first.applicationMessage, Data("bob-first".utf8))

		try Corpus.say(&nativeAlice, "alice-1", to: &nativeBob)
	}

	func testInstalledButUnfoldedBobExportNowSucceeds() throws {
		let capture = try Corpus.capture(self)
		let minted = try Corpus.mint(try Corpus.export(try capture.row("bob")))
		var nativeBob = try Native.restore(
			core: nil, checkpoint: minted.archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		var nativeAlice = try Corpus.native(capture, "alice")

		// Alice folded bob's still-outstanding catch-up Upd (the recv-classical lag
		// `leafKeys.recvClassical.pending[dedicatedId]` carried across the mint), converging
		// her copy to his dedicated identity. Bob's install-then-confirm frame is his
		// first-ever send but lands as a window entry rather than framed, so retry with the
		// minted window blob on `.ownOfferWindowRequired`.
		let commit = try XCTUnwrap(capture.frames(from: "alice").first)
		XCTAssertEqual(commit.expected, "alice-commit")
		let bobOpened: TwoMLSPQSession.IncomingResult
		do {
			bobOpened = try nativeBob.processIncoming(commit.bytes)
		} catch TwoMLSPQSession.TwoMLSError.ownOfferWindowRequired {
			let window = try XCTUnwrap(
				minted.ownOfferWindow,
				"the mint must have returned a window if native demands one")
			bobOpened = try nativeBob.processIncoming(
				commit.bytes, ownOfferWindow: window.archive)
		}
		guard case .decrypted(let bobDecrypted) = bobOpened else {
			return XCTFail("expected a decrypted application frame, got \(bobOpened)")
		}
		XCTAssertEqual(bobDecrypted.applicationMessage, Data("alice-commit".utf8))
		XCTAssertTrue(
			bobDecrypted.didApplyRemoteCommit,
			"bob should see alice's fold of his catch-up applied")

		for frame in capture.frames(from: "alice").dropFirst() {
			try Corpus.open(frame.bytes, on: &nativeBob, expecting: frame.expected)
		}
		try Corpus.say(&nativeBob, "post-convergence-bob", to: &nativeAlice)
	}

	// MARK: - PQ round helpers

	/// Bob sends on his PQ turn and returns the side-band leg that send parked.
	private func bobOpensTurn(_ bob: inout Native, to alice: inout Native) throws -> Data {
		XCTAssertTrue(bob.myPQTurn)
		_ = try bob.prepareToEncrypt()
		let frame = try bob.encrypt(Data("bob-turn".utf8))
		try Corpus.open(frame.frame, on: &alice, expecting: "bob-turn")
		return try XCTUnwrap(bob.pqPendingOutbound())
	}

	/// Bob's A.4: alice answers, bob binds, and alice's Upd folded by bob discharges the
	/// bind, passing the turn to alice.
	private func completeBobsA4(_ ek: Data, _ bob: inout Native, with alice: inout Native)
		throws
	{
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

	/// Alice's A.4 on her next send: bob answers, alice binds, and her discharge commit
	/// passes the turn back to bob. It folds bob's offer only when asked to.
	private func completeAlicesA4(
		_ alice: inout Native, with bob: inout Native, foldingBobsOffer: Bool
	) throws {
		_ = try alice.prepareToEncrypt()
		let aliceMsg = try alice.encrypt(Data("a4-open".utf8))
		try Corpus.open(aliceMsg.frame, on: &bob)
		let ek = try XCTUnwrap(alice.pqPendingOutbound())
		_ = try alice.pqRatchetBind(try bob.pqRatchetRespond(ek).frame)
		if foldingBobsOffer {
			_ = try bob.prepareToEncrypt()
			let bobOffer = try bob.encrypt(Data("catch-up-offer".utf8))
			let offered = try Corpus.open(bobOffer.frame, on: &alice)
			_ = try alice.queueProposal(digest: offered.queuedProposal.digest)
		}
		XCTAssertTrue(try alice.prepareToEncrypt().didCommit)
		let aliceCommit = try alice.encrypt(Data("a4-bind-commit".utf8))
		try Corpus.open(aliceCommit.frame, on: &bob)
	}
}
