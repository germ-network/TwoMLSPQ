import Foundation
import MLSCrypto
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import TwoMLSPQSession
import XCTest

// A totality sweep, not a regression pin: eight export shapes the round-trip suites
// don't otherwise exercise, read from frozen rows and pushed through export -> map -> mint ->
// restore with minimal assertions. The point is coverage of native's acceptance, not any
// field's exact value — a native refusal here is a bug to report, not to paper over.

@available(macOS 26, iOS 26, *)
final class MintCoverageTests: XCTestCase {
	private typealias Corpus = FrozenCorpus
	private typealias Native = TwoMLSPQSession.TwoMLSSession

	private func restoreMinted(_ minted: SessionMigrator.MintResult) throws -> Native {
		try Native.restore(
			core: nil, checkpoint: minted.archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
	}

	// MARK: - 1. Pre-establishment initiator

	/// A bare pre-establishment initiator with an app payload attached. `recvGroup` is nil
	/// and both reservations stand in for groups that don't exist yet.
	func testPreEstablishmentInitiatorWithPayloadMintsAndRestores() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("alice"))
		XCTAssertNil(
			export.recvGroup, "a pre-establishment initiator has no recv group yet")
		XCTAssertEqual(export.initialAppPayload, Data("mc-host-signed".utf8))
		XCTAssertEqual(export.identity.classicalInitSecretKey?.count, 32)
		XCTAssertNotNil(export.leafKeys.recvClassical.current, "recv-classical reservation")
		XCTAssertNotNil(export.leafKeys.recvPq.current, "recv-PQ reservation")
		XCTAssertNoThrow(try restoreMinted(try Corpus.mint(export)))
	}

	// MARK: - 2. Card initiator rotated while stalled at A.3

	/// A pipelined-A.3 (card) initiator who has sent her bootstrap KP and establishment
	/// envelope, and processed bob's return welcome, but has not yet bound — the A.3 round
	/// is open and stalled. A classical rotation self-driven in that window (never
	/// delivered) must still export and mint cleanly.
	func testCardInitiatorRotatedWhileStalledAtA3() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("alice"))
		XCTAssertNotNil(export.bootstrapKpSecret, "A.3 is still outstanding")
		XCTAssertNotNil(export.rotationCandidate, "the self-driven rotation is staged")
		XCTAssertNoThrow(try restoreMinted(try Corpus.mint(export)))
	}

	// MARK: - 3. Four-candidate export

	/// Four distinct classical candidates staged in a row, none ever folded — each rides
	/// `recv_classical`'s pending set, and `send_classical`'s stays empty.
	func testFourCandidateExportMintsAndRestores() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("alice"))
		XCTAssertGreaterThanOrEqual(
			export.leafKeys.recvClassical.pending.count, 4,
			"all four staged candidates should ride recv-classical's pending set")
		XCTAssertTrue(export.leafKeys.sendClassical.pending.isEmpty)
		XCTAssertNoThrow(try restoreMinted(try Corpus.mint(export)))
	}

	// MARK: - 4. A window of more than 64 offers

	/// 70 same-identity refreshes, never folded, exceed the 64-entry sampled trial native
	/// applies to the offer window, exercised against real (not synthetic) cache data.
	func testOwnOfferWindowOver64EntriesMintsAndRestores() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("alice"))
		let window = try XCTUnwrap(
			export.deployedState?.ownOffers,
			"70 unfolded refreshes must produce a window")
		XCTAssertGreaterThan(window.offers.count, 64)

		let minted = try Corpus.mint(export)
		XCTAssertNotNil(minted.ownOfferWindow)
		XCTAssertNoThrow(try restoreMinted(minted))
	}

	// MARK: - 5. Mid-prepare export

	/// Exported with a `prepareToEncrypt` outstanding (no paired `encrypt` yet): the
	/// latest offer is framed and `Placement::Snapshot`-routed, excluded from the window.
	func testMidPrepareExportMintsAndRestores() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("alice"))
		XCTAssertFalse(
			export.stagedUpdates.isEmpty, "the outstanding prepare stages an Upd")
		XCTAssertNoThrow(try restoreMinted(try Corpus.mint(export)))
	}

	// MARK: - 6. A `pq_wedged` export

	/// No way exists to latch `pq_wedged` deliberately — it only sets past a bind's point of
	/// no return on a genuine internal failure the public API can't trigger on demand. So a
	/// synthetic mutation stands in: native's mint must carry the wedged flag through
	/// (`deployedState.pqWedged` is a straight passthrough) rather than reject it.
	func testPqWedgedExportMintsAndRestores() throws {
		let capture = try Corpus.capture(self)
		var export = try Corpus.export(try capture.row("alice"))
		var deployed =
			export.deployedState
			?? TwoMLSPQBinding.SessionMigrationDeployedState(
				ownOffers: nil, pqWedged: nil,
				noCustody: TwoMLSPQBinding.SessionMigrationNoCustody(
					sendClassical: false, sendPq: false, recvClassical: false,
					recvPq: false))
		deployed.pqWedged = .bootstrap
		export.deployedState = deployed

		let restored = try restoreMinted(try Corpus.mint(export))
		XCTAssertTrue(restored.pqSideBandWedged)
	}

	// MARK: - 7. The no-custody state

	/// Alice's send-PQ signer (installed at `initiate`) is never itself refreshed; three
	/// classical rotations ran while her recv-PQ leaf (populated only at bob's A.3 join) sat
	/// untouched, so bob's post-bind A.5 catch-up moved alice's send-PQ signer while nothing
	/// refreshed recv-PQ — it ends up presenting a key the derive pool can no longer
	/// produce. A genuine no-custody state, unlike the synthetic `pq_wedged` case above.
	func testRecvPqNoCustodyExportMintsAndRestores() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("alice"))
		let deployed = try XCTUnwrap(export.deployedState)
		XCTAssertTrue(
			deployed.noCustody.recvPq,
			"expected recv_pq no_custody once the handoff drops the last copy of D")
		XCTAssertFalse(deployed.noCustody.sendClassical)
		XCTAssertFalse(deployed.noCustody.sendPq)
		XCTAssertFalse(deployed.noCustody.recvClassical)
		XCTAssertNil(export.leafKeys.recvPq.current)

		let restored = try restoreMinted(try Corpus.mint(export))
		XCTAssertTrue(restored.noCustody.contains(.recvPQ))
	}

	// MARK: - 8. Pre-A.3 acceptor

	/// A confirmed pair before A.3: bob's send-PQ isn't founded yet, so his export carries the
	/// canonical empty set, neither a reservation nor no-custody. Native bob then answers A.3
	/// himself on a freshly minted key, and alice (migrated too) binds and discharges.
	func testPreA3AcceptorExportsEmptySendPqAndAnswersA3Natively() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("bob"))
		XCTAssertNil(export.leafKeys.sendPq.current)
		XCTAssertTrue(export.leafKeys.sendPq.pending.isEmpty)
		XCTAssertFalse(export.deployedState?.noCustody.sendPq ?? false)

		var nativeBob = try restoreMinted(try Corpus.mint(export))
		var nativeAlice = try Corpus.native(capture, "alice")
		XCTAssertFalse(nativeBob.isFullyEstablished)

		// Alice's A.3 opener, recorded before she was frozen.
		let kp = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(kp.api, "pqBootstrapRespond")
		let welcomePrime = try nativeBob.pqBootstrapRespond(kp.bytes).frame
		XCTAssertTrue(nativeBob.isFullyEstablished)
		_ = try nativeAlice.pqBootstrapJoin(welcomePrime)

		_ = try nativeBob.prepareToEncrypt()
		let bobUpd = try nativeBob.encrypt(Data("mc-a3-bob-upd".utf8))
		let offered = try Corpus.open(bobUpd.frame, on: &nativeAlice)
		_ = try nativeAlice.queueProposal(digest: offered.queuedProposal.digest)
		XCTAssertTrue(try nativeAlice.prepareToEncrypt().didCommit)
		let aliceCommit = try nativeAlice.encrypt(Data("mc-a3-alice-commit".utf8))
		try Corpus.open(aliceCommit.frame, on: &nativeBob, expecting: "mc-a3-alice-commit")
		XCTAssertTrue(nativeAlice.isFullyEstablished)

		try Corpus.say(&nativeBob, "mc-a3-bob-msg", to: &nativeAlice)
	}
}
