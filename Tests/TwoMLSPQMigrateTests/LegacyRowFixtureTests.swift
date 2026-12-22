import Foundation
import MLSCrypto
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import XCTest

// Testable only to read a native group's PQ epoch, which has no public accessor for the
// receive side.
@testable import TwoMLSPQSession

// Proves that `PQSession.Persisted` rows written by older TwoMLSPQ releases (pre-`swift_export`)
// still restore, and that each row migrates to the native engine and keeps messaging. Covers
// three historical binding contracts, one fixture directory each — see Fixtures/v0.15.0/README.md
// (binding contract 32), Fixtures/v0.16.0/README.md (binding contract 33) and
// Fixtures/v0.21.0/README.md for what the six capture points (p1-p6) represent and how they were
// generated — p4/p5/p6 additionally pin that a PQ round left PARKED (never delivered — a session
// whose side-band transport stalled, permanently for p4, after A.3 for p5, or in the field shape
// p6 exercises) still HEALS after migration once the parked leg is finally delivered.
//
// `LegacyRowFixtureTests` reads `Fixtures/<Self.fixtureVersion>`; the `V015` and `V021`
// subclasses override that alone — XCTest runs every inherited test method on each subclass, so
// the whole suite below runs once per pinned contract with no duplicated test bodies.
//
// Each test restores the legacy rows a live Rust engine froze (`Fixtures/v0.21.0/<Suite>/<test>`,
// recorded per test class), migrates every party that acts afterwards to the native engine,
// and replays any frame the Rust side sent before its freeze point. A test name that mentions a
// "Rust" peer names the legacy row's origin: that peer acts natively once migrated.
//
// This target does NOT depend on `TwoMLSPQ` (Package.swift name collisions) — rows are decoded
// with a local `Codable` matching `PQSession.Persisted`'s JSON shape, and restored through the
// raw binding, the app's own migration path.

private struct FixtureMeta: Codable {
	struct SideSeqs: Codable {
		var coreSeq: UInt64?
		var checkpointSeq: UInt64
		/// This side's own `isFullyEstablished()` at capture.
		var isFullyEstablished: Bool
		/// This side's own `PQSession.turn` at capture — `"weInitiate"` / `"theyInitiate"`.
		var turn: String
		/// Whether this side still owed an outbound side-band leg at capture.
		var legParked: Bool
	}
	struct PointInfo: Codable {
		/// Per-point, not shared — p6 is an independent identity pair from p1-p5.
		var dedicatedId: String
		var initiator: SideSeqs
		var acceptor: SideSeqs
	}
	var points: [String: PointInfo]
}

private enum FixtureTestError: Error {
	case missingMetaPoint(String)
}

@available(macOS 26, iOS 26, *)
class LegacyRowFixtureTests: XCTestCase {
	/// The `Fixtures/<version>` subdirectory this run restores the point rows from. Override in
	/// a subclass to point at a different pinned binding contract.
	class var fixtureVersion: String { "v0.16.0" }

	private typealias Corpus = FrozenCorpus
	private typealias Native = TwoMLSPQSession.TwoMLSSession

	private func loadMeta() throws -> FixtureMeta {
		let url = Corpus.root.appendingPathComponent(Self.fixtureVersion)
			.appendingPathComponent("meta.json")
		return try JSONDecoder().decode(FixtureMeta.self, from: try Data(contentsOf: url))
	}

	private func restore(_ export: TwoMLSPQBinding.SessionMigrationExport) throws -> Native {
		try Native.restore(
			core: nil, checkpoint: try Corpus.mint(export).archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
	}

	/// Restore a point row, export it, and make meta's seq/establishment/turn/parked-leg claims
	/// real against the export: its `stateSeq`, group halves, PQ turn and parked side-band leg
	/// must all match what meta recorded for that row at capture, and — acceptor only — its
	/// identity must be meta's dedicated id.
	private func verifiedExport(
		point: String, side: String, file: StaticString = #filePath, line: UInt = #line
	) throws -> TwoMLSPQBinding.SessionMigrationExport {
		let row = try Corpus.pointRow(version: Self.fixtureVersion, point, side)
		let meta = try loadMeta()
		guard let pointMeta = meta.points[point] else {
			throw FixtureTestError.missingMetaPoint(point)
		}
		let sideMeta = side == "initiator" ? pointMeta.initiator : pointMeta.acceptor
		let export = try Corpus.export(row)

		XCTAssertEqual(
			export.stateSeq, max(sideMeta.coreSeq ?? 0, sideMeta.checkpointSeq),
			"\(point)/\(side): exported stateSeq should match meta's recorded seq",
			file: file, line: line)
		XCTAssertEqual(
			export.sendGroup.pq != nil && export.recvGroup?.pq != nil,
			sideMeta.isFullyEstablished,
			"\(point)/\(side): establishment should match meta's recorded value",
			file: file, line: line)
		XCTAssertEqual(
			export.pqTurnMine, sideMeta.turn == "weInitiate",
			"\(point)/\(side): the PQ turn should match meta's recorded turn",
			file: file, line: line)
		XCTAssertEqual(
			export.pendingSideBand != nil, sideMeta.legParked,
			"\(point)/\(side): parked-leg state should match meta's recorded legParked",
			file: file, line: line)
		XCTAssertEqual(export.initiated, side == "initiator", file: file, line: line)
		if side == "acceptor" {
			XCTAssertEqual(
				export.identity.clientId,
				Data(base64Encoded: pointMeta.dedicatedId),
				"\(point)/acceptor: the identity should be the dedicated id",
				file: file,
				line: line)
		}
		return export
	}

	/// A point row's party migrated to native: the row the legacy release wrote, not a re-save.
	private func legacyNative(point: String, side: String) throws -> Native {
		try restore(try verifiedExport(point: point, side: side))
	}

	// MARK: - meta sanity

	/// At least one captured row must have coreSeq > checkpointSeq, so the core-splice restore
	/// path (core's identity/classical/meta layered over the checkpoint's PQ trees) is
	/// actually exercised by the points below, not just a checkpoint-only restore.
	/// `verifiedExport`'s own stateSeq assertion is what makes this claim real rather than a
	/// check on the JSON alone.
	func testAtLeastOneRowExercisesCoreSplice() throws {
		let meta = try loadMeta()
		let exercised = meta.points.values.contains {
			($0.initiator.coreSeq ?? 0) > $0.initiator.checkpointSeq
				|| ($0.acceptor.coreSeq ?? 0) > $0.acceptor.checkpointSeq
		}
		XCTAssertTrue(
			exercised,
			"expected at least one row with coreSeq > checkpointSeq across the captured points"
		)
	}

	// MARK: - Restore + liveness, per point

	func testP1RestoresAndStaysLive() throws {
		try assertRestoreAndLiveness(point: "p1-bob-sent-unfolded")
	}

	func testP2RestoresAndStaysLive() throws {
		try assertRestoreAndLiveness(point: "p2-converged")
	}

	func testP3RestoresAndStaysLive() throws {
		try assertRestoreAndLiveness(point: "p3-steady")
	}

	/// Restore both rows of a point, verify them against meta, then prove they migrate to a
	/// native pair that is live (not just decodable): a message each way, a committing round
	/// each way, a message each way. Only the settled points run here — p4/p5/p6 carry a parked
	/// leg, and their healing is a separate, dedicated test below.
	private func assertRestoreAndLiveness(point: String) throws {
		var alice = try restore(try verifiedExport(point: point, side: "initiator"))
		var bob = try restore(try verifiedExport(point: point, side: "acceptor"))

		try Corpus.say(&alice, "\(point)-alice-1", to: &bob)
		try Corpus.say(&bob, "\(point)-bob-1", to: &alice)
		try commitRound(binder: &alice, peer: &bob, tag: "\(point)-a")
		try commitRound(binder: &bob, peer: &alice, tag: "\(point)-b")
		try Corpus.say(&alice, "\(point)-alice-2", to: &bob)
		try Corpus.say(&bob, "\(point)-bob-2", to: &alice)
	}

	/// The parked points restore, verify against meta, and still carry their parked state.
	func testP4P5P6RowsVerifyAgainstMeta() throws {
		for point in ["p4-a3-stalled", "p5-a4-stalled", "p6-a3-responded-stalled"] {
			_ = try verifiedExport(point: point, side: "initiator")
			_ = try verifiedExport(point: point, side: "acceptor")
		}
	}

	// MARK: - Initiator migration, every point, with a committing round each way

	func testP1InitiatorMigratesAndMessagesRustAcceptor() throws {
		try assertInitiatorMigrates(point: "p1-bob-sent-unfolded")
	}

	func testP2InitiatorMigratesAndMessagesRustAcceptor() throws {
		try assertInitiatorMigrates(point: "p2-converged")
	}

	func testP3InitiatorMigratesAndMessagesRustAcceptor() throws {
		try assertInitiatorMigrates(point: "p3-steady")
	}

	func testP4InitiatorMigratesAndMessagesRustAcceptor() throws {
		try assertInitiatorMigrates(point: "p4-a3-stalled")
	}

	func testP5InitiatorMigratesAndMessagesRustAcceptor() throws {
		try assertInitiatorMigrates(point: "p5-a4-stalled")
	}

	func testP6InitiatorMigratesAndMessagesRustAcceptor() throws {
		try assertInitiatorMigrates(point: "p6-a3-responded-stalled")
	}

	/// Mint a native archive from the initiator row's export and restore it. The acceptor's
	/// message, recorded before it froze, decrypts on the migrated initiator; the acceptor row
	/// is migrated too and the pair runs a committing round each way before a final message
	/// each way.
	private func assertInitiatorMigrates(point: String) throws {
		let capture = try Corpus.capture(self)
		var nativeAlice = try legacyNative(point: point, side: "initiator")
		var nativeBob = try Corpus.native(capture, "bob")

		let inbound = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(inbound.expected, "\(point)-bob-to-migrated-alice")
		try Corpus.open(inbound.bytes, on: &nativeAlice, expecting: inbound.expected)
		try Corpus.say(&nativeAlice, "\(point)-migrated-alice-to-bob", to: &nativeBob)

		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: point)
		try commitRound(binder: &nativeBob, peer: &nativeAlice, tag: point)

		try Corpus.say(&nativeAlice, "\(point)-final-alice", to: &nativeBob)
		try Corpus.say(&nativeBob, "\(point)-final-bob", to: &nativeAlice)
	}

	// MARK: - Acceptor export: p1-p6 export (the Rust exporter no longer refuses an
	// unconverged recv-classical leaf)

	/// p1: bob has sent his catch-up Upd but alice hasn't folded it yet, so his
	/// recv-classical leaf still presents the invitation identity's key — the custody
	/// search resolves this, so the export carries it rather than refusing, same as
	/// every other point.
	func testP1AcceptorExportNowSucceeds() throws {
		try assertAcceptorMigrates(point: "p1-bob-sent-unfolded")
	}

	func testP2AcceptorMigratesAndMessagesRustInitiator() throws {
		try assertAcceptorMigrates(point: "p2-converged")
	}

	func testP3AcceptorMigratesAndMessagesRustInitiator() throws {
		try assertAcceptorMigrates(point: "p3-steady")
	}

	func testP4AcceptorMigratesAndMessagesRustInitiator() throws {
		try assertAcceptorMigrates(point: "p4-a3-stalled")
	}

	func testP5AcceptorMigratesAndMessagesRustInitiator() throws {
		try assertAcceptorMigrates(point: "p5-a4-stalled")
	}

	func testP6AcceptorMigratesAndMessagesRustInitiator() throws {
		try assertAcceptorMigrates(point: "p6-a3-responded-stalled")
	}

	/// The acceptor row at `point` exports, mints, and restores natively; the initiator's
	/// message, recorded before it froze, decrypts on it. The initiator row is migrated too and
	/// the pair runs a message each way plus a committing round each way — mirrors
	/// `assertInitiatorMigrates` with the roles swapped.
	private func assertAcceptorMigrates(point: String) throws {
		let capture = try Corpus.capture(self)
		let export = try verifiedExport(point: point, side: "acceptor")
		XCTAssertNotNil(
			export.pqLeafCustody, "\(point): the acceptor's PQ custody should export")
		var nativeBob = try restore(export)
		var nativeAlice = try Corpus.native(capture, "alice")

		let inbound = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(inbound.expected, "\(point)-alice-to-migrated-bob")
		try Corpus.open(inbound.bytes, on: &nativeBob, expecting: inbound.expected)
		try Corpus.say(&nativeBob, "\(point)-migrated-bob-to-alice", to: &nativeAlice)

		try commitRound(binder: &nativeBob, peer: &nativeAlice, tag: point)
		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: point)

		try Corpus.say(&nativeBob, "\(point)-final-bob", to: &nativeAlice)
		try Corpus.say(&nativeAlice, "\(point)-final-alice", to: &nativeBob)
	}

	// MARK: - Field-state healing (the real card shape)

	/// p6(i): the acceptor (bob) migrates to native. Bob's parked Welcome' response must
	/// survive export and restore, taken off native bob's own side-band peek — as a live host
	/// would to re-send a dropped leg — then discharged with alice as binder.
	func testP6AcceptorMigratedHealsA3WithRustInitiator() throws {
		let export = try verifiedExport(point: "p6-a3-responded-stalled", side: "acceptor")
		XCTAssertNotNil(
			export.pendingSideBand, "bob's parked Welcome' should be in the export")
		XCTAssertNotNil(export.pqInflight, "bob's bootstrap-responded state should export")
		var nativeBob = try restore(export)
		var nativeAlice = try legacyNative(
			point: "p6-a3-responded-stalled", side: "initiator")

		// Bob answered A.3 himself before capture, so his send.pq and recv.pq are already
		// founded — native bob is fully established right off restore, before the heal
		// below even runs. Migration must preserve that.
		XCTAssertTrue(
			nativeBob.isFullyEstablished,
			"native bob's own A.3 response should already be complete after restore")

		let welcomePrimeSealed = try XCTUnwrap(
			nativeBob.pqPendingOutbound(),
			"native bob should still hold the parked Welcome' after migration")
		_ = try nativeAlice.pqBootstrapJoin(welcomePrimeSealed)

		// Discharge: bob (peer) offers, alice (binder) commits.
		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: "p6h")
		XCTAssertTrue(
			nativeAlice.isFullyEstablished, "the healed round should establish alice")
		XCTAssertNil(nativeAlice.pqPendingOutbound(), "alice should have nothing parked")
		XCTAssertNil(nativeBob.pqPendingOutbound(), "bob should have nothing parked")
		XCTAssertFalse(
			nativeAlice.myPQTurn,
			"the discharge should pass the PQ turn away from alice")
		XCTAssertTrue(nativeBob.myPQTurn, "the discharge should pass the PQ turn to bob")

		try Corpus.say(&nativeAlice, "p6h-alice-msg", to: &nativeBob)
		try Corpus.say(&nativeBob, "p6h-bob-msg", to: &nativeAlice)
		try commitRound(binder: &nativeBob, peer: &nativeAlice, tag: "p6h-2")
		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: "p6h-3")
	}

	/// p6(ii): the initiator (alice) migrates to native. Bob's parked Welcome', recorded
	/// before he froze, is delivered straight into native alice's `pqBootstrapJoin`, joining
	/// and owing the bind in one call; the bind then discharges with native alice as binder.
	func testP6InitiatorMigratedHealsA3WithRustAcceptor() throws {
		let capture = try Corpus.capture(self)
		var nativeAlice = try legacyNative(
			point: "p6-a3-responded-stalled", side: "initiator")
		var (nativeBob, bobWindow) = try Corpus.nativeWithWindow(capture, "bob")

		// Native alice's `pqBootstrapJoin` unseals `inbound` itself.
		let frames = capture.frames(from: "bob")
		XCTAssertEqual(frames.count, 2)
		XCTAssertEqual(frames[0].api, "pqBootstrapJoin")
		_ = try nativeAlice.pqBootstrapJoin(frames[0].bytes)

		// Discharge: bob (peer) offered an Upd, native alice (binder) commits it.
		XCTAssertEqual(frames[1].expected, "p6h2-bob-upd")
		let aliceDecrypted = try Corpus.open(frames[1].bytes, on: &nativeAlice)
		_ = try nativeAlice.queueProposal(digest: aliceDecrypted.queuedProposal.digest)
		XCTAssertTrue(
			try nativeAlice.prepareToEncrypt().didCommit,
			"native alice's discharge commit should fold bob's offered Upd")
		let aliceCommitFrame = try nativeAlice.encrypt(Data("p6h2-alice-commit".utf8))
		try Corpus.open(
			aliceCommitFrame.frame, on: &nativeBob, window: bobWindow,
			expecting: "p6h2-alice-commit")

		XCTAssertTrue(
			nativeAlice.isFullyEstablished,
			"the healed round should establish native alice")
		XCTAssertNil(nativeAlice.pqPendingOutbound(), "alice should have nothing parked")
		XCTAssertNil(nativeBob.pqPendingOutbound(), "bob should have nothing parked")
		XCTAssertFalse(
			nativeAlice.myPQTurn,
			"the discharge should pass the PQ turn away from alice")
		XCTAssertTrue(nativeBob.myPQTurn, "the discharge should pass the PQ turn to bob")

		try Corpus.say(&nativeAlice, "p6h2-alice-msg", to: &nativeBob)
		try Corpus.say(&nativeBob, "p6h2-bob-msg", to: &nativeAlice)
		try commitRound(binder: &nativeBob, peer: &nativeAlice, tag: "p6h2-2")
		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: "p6h2-3")
	}

	/// p4(iii): the initiator (alice) migrates to native. p4 is earlier than p6 — alice's KP'
	/// was parked but bob never responded — so the round runs A.3's full shape: KP' to bob,
	/// his Welcome' back to native alice, then discharge.
	func testP4InitiatorMigratedHealsA3WithRustAcceptor() throws {
		let export = try verifiedExport(point: "p4-a3-stalled", side: "initiator")
		XCTAssertNotNil(
			export.pendingSideBand, "alice's parked KP' leg should be in the export")
		var nativeAlice = try restore(export)
		var nativeBob = try legacyNative(point: "p4-a3-stalled", side: "acceptor")

		let sealedKp = try XCTUnwrap(
			nativeAlice.pqPendingOutbound(),
			"native alice should still hold her parked KP' after migration")
		let welcomePrime = try nativeBob.pqBootstrapRespond(sealedKp).frame
		// Native's `pqBootstrapJoin` unseals `inbound` itself.
		_ = try nativeAlice.pqBootstrapJoin(welcomePrime)

		// Discharge: bob (peer) offers, native alice (binder) commits.
		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: "p4h")
		XCTAssertTrue(
			nativeAlice.isFullyEstablished,
			"the healed round should establish native alice")
		XCTAssertNil(nativeAlice.pqPendingOutbound(), "alice should have nothing parked")
		XCTAssertNil(nativeBob.pqPendingOutbound(), "bob should have nothing parked")
		XCTAssertFalse(
			nativeAlice.myPQTurn,
			"the discharge should pass the PQ turn away from alice")
		XCTAssertTrue(nativeBob.myPQTurn, "the discharge should pass the PQ turn to bob")

		try Corpus.say(&nativeAlice, "p4h-alice-msg", to: &nativeBob)
		try Corpus.say(&nativeBob, "p4h-bob-msg", to: &nativeAlice)
		try commitRound(binder: &nativeBob, peer: &nativeAlice, tag: "p4h-2")
		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: "p4h-3")
	}

	/// p5's A.4 heal: unlike p4/p6's A.3, p5 is already fully established and mid a routine A.4
	/// ratchet. Fixture meta pins the initiator as turn holder with the parked leg, so that
	/// side migrates to native; native's side-band take returns the parked EK, bob responds
	/// with the CT, and native binds it directly.
	func testP5A4HealMigratesInitiatorToNative() throws {
		let export = try verifiedExport(point: "p5-a4-stalled", side: "initiator")
		XCTAssertNotNil(
			export.pendingSideBand, "alice's parked A.4 EK should be in the export")
		XCTAssertNotNil(export.pqInflight, "the in-flight A.4 round should export")
		var nativeAlice = try restore(export)
		var nativeBob = try legacyNative(point: "p5-a4-stalled", side: "acceptor")
		XCTAssertTrue(nativeAlice.myPQTurn, "the turn holder should still hold the PQ turn")

		let sealedEk = try XCTUnwrap(
			nativeAlice.pqPendingOutbound(),
			"native alice should still hold the parked A.4 EK after migration")
		let ct = try nativeBob.pqRatchetRespond(sealedEk)
		// Native's `pqRatchetBind` unseals `inbound` itself. A successful bind, plus the
		// discharge and continued messaging below, is the completion proof this test relies on.
		_ = try nativeAlice.pqRatchetBind(ct.frame)
		XCTAssertNil(nativeAlice.pqPendingOutbound(), "alice should have nothing parked")

		// Discharge the turn holder's owed bind: bob (peer) offers, native alice (binder) commits.
		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: "p5h")
		XCTAssertNil(nativeBob.pqPendingOutbound(), "bob should have nothing parked")
		XCTAssertFalse(
			nativeAlice.myPQTurn,
			"the discharge should pass the PQ turn away from alice")
		XCTAssertTrue(nativeBob.myPQTurn, "the discharge should pass the PQ turn to bob")

		try Corpus.say(&nativeAlice, "p5h-alice-msg", to: &nativeBob)
		try Corpus.say(&nativeBob, "p5h-bob-msg", to: &nativeAlice)
		try commitRound(binder: &nativeBob, peer: &nativeAlice, tag: "p5h-2")
		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: "p5h-3")
	}

	/// An owed bind (bound but not yet discharged) is pending-advance state the export
	/// carries independent of any parked side-band leg — isolated here on a session where
	/// neither `pendingSideBand` nor `pqInflight` is set. Migrate bob after an ordinary A.4
	/// bind with nothing parked; native must still discharge the owed bind on an ordinary
	/// committing round.
	func testOwedBindCarriesAcrossTheExport() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("bob"))
		XCTAssertNotNil(
			export.owedBind, "bob's owed classical bind should be in the export")
		XCTAssertNil(export.pendingSideBand, "nothing is parked at this point")
		XCTAssertNil(export.pqInflight, "no A.3/A.4/A.5 round is in flight at this point")
		var nativeBob = try restore(export)
		var (nativeAlice, aliceWindow) = try Corpus.nativeWithWindow(capture, "alice")
		let aliceEpochBefore = recvPQEpoch(of: nativeAlice)

		// Discharge: alice (peer) offered an Upd before she froze, native bob (binder, who
		// owes the bind) commits.
		let upd = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(upd.expected, "owed-bind-alice-upd")
		let bobDecrypted = try Corpus.open(upd.bytes, on: &nativeBob)
		_ = try nativeBob.queueProposal(digest: bobDecrypted.queuedProposal.digest)
		XCTAssertTrue(
			try nativeBob.prepareToEncrypt().didCommit,
			"the owed bind needs a committing round")
		let bobCommitFrame = try nativeBob.encrypt(Data("owed-bind-bob-commit".utf8))
		try Corpus.open(
			bobCommitFrame.frame, on: &nativeAlice, window: aliceWindow,
			expecting: "owed-bind-bob-commit")

		XCTAssertTrue(
			nativeAlice.isFullyEstablished, "the discharge should not disturb this")
		XCTAssertTrue(nativeBob.isFullyEstablished, "the discharge should not disturb this")
		XCTAssertGreaterThan(
			recvPQEpoch(of: nativeAlice), aliceEpochBefore,
			"the discharge carries the PQ half: alice's PQ epoch advances")
	}

	/// Mutation: blank `owedBind` before minting. The discharge round then succeeds as an
	/// ordinary classical commit with no PQ half riding it — alice's PQ epoch never
	/// advances, and the dropped bind is silently lost rather than surfacing as an error.
	func testBlankedOwedBindLosesTheBindSilently() throws {
		let capture = try Corpus.capture(self)
		var export = try Corpus.export(try capture.row("bob"))
		XCTAssertNotNil(export.owedBind)
		export.owedBind = nil
		var nativeBob = try restore(export)
		var (nativeAlice, aliceWindow) = try Corpus.nativeWithWindow(capture, "alice")
		let pqEpochBefore = recvPQEpoch(of: nativeAlice)

		let upd = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(upd.expected, "blank-owed-upd")
		let bobDecrypted = try Corpus.open(upd.bytes, on: &nativeBob)
		_ = try nativeBob.queueProposal(digest: bobDecrypted.queuedProposal.digest)
		XCTAssertTrue(
			try nativeBob.prepareToEncrypt().didCommit,
			"the classical fold succeeds on its own — nothing detects the missing PQ half"
		)
		let bobCommitFrame = try nativeBob.encrypt(Data("blank-owed-commit".utf8))
		try Corpus.open(
			bobCommitFrame.frame, on: &nativeAlice, window: aliceWindow,
			expecting: "blank-owed-commit")

		XCTAssertEqual(
			recvPQEpoch(of: nativeAlice), pqEpochBefore,
			"alice's PQ epoch never advances — the ratchet she already applied is never acked"
		)
	}

	// MARK: - Mutation: blanking the pending-advance state breaks the heal

	/// p6, blanking only `pendingSideBand` (`pqInflight` intact). Alice retries her own
	/// parked KP' — the retry a host would attempt after a dropped delivery — but bob's
	/// send.pq is already founded, so `pqBootstrapRespond`'s idempotent branch needs a
	/// retained frame to re-serve and finds none: alice never receives a fresh Welcome' and
	/// never establishes, proving `pendingSideBand` is load-bearing.
	func testBlankedPendingSideBandBreaksP6AcceptorHeal() throws {
		let capture = try Corpus.capture(self)
		let point = "p6-a3-responded-stalled"
		let intact = try verifiedExport(point: point, side: "acceptor")
		var blanked = intact
		blanked.pendingSideBand = nil
		var nativeBob = try restore(blanked)
		var nativeAlice = try Corpus.native(capture, "alice")

		XCTAssertNil(
			nativeBob.pqPendingOutbound(),
			"the blanked export leaves nothing for native bob's own side-band take")

		// Alice's own parked KP', recorded before she froze, retried against bob.
		let sealedKp = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(sealedKp.expected, "throws duplicateSideBand")
		XCTAssertThrowsError(try nativeBob.pqBootstrapRespond(sealedKp.bytes)) { error in
			XCTAssertEqual(error as? TwoMLSPQSession.TwoMLSError, .duplicateSideBand)
		}

		// Control: with `pendingSideBand` intact the same retry is served the retained
		// Welcome', and alice joins and establishes.
		var intactBob = try restore(intact)
		let welcomePrime = try intactBob.pqBootstrapRespond(sealedKp.bytes).frame
		_ = try nativeAlice.pqBootstrapJoin(welcomePrime)
		XCTAssertTrue(nativeAlice.isFullyEstablished)
	}

	/// The same p6 shape, blanking only `pqInflight` (`pendingSideBand` intact). This field
	/// gates neither `pqPendingOutbound()` nor the idempotent respond branch (both key off
	/// `pendingSideBand`/`sendGroup.pq`), so alice still receives and binds a fresh
	/// Welcome'. The heal instead breaks at `applyBind`, which switches on `pqInflight` and
	/// requires `.bootstrapResponded`/`.responding`/`.rekeyResponded` before applying an
	/// incoming bind commit — blanked, its `default` arm throws `sessionNotReady`.
	func testBlankedPqInflightBreaksP6AcceptorHealAtTheBindApply() throws {
		var export = try verifiedExport(point: "p6-a3-responded-stalled", side: "acceptor")
		export.pqInflight = nil
		var nativeBob = try restore(export)
		var nativeAlice = try legacyNative(
			point: "p6-a3-responded-stalled", side: "initiator")

		// Reads `pendingSideBand`, left intact — unaffected by the blanked `pqInflight`.
		let welcomePrimeSealed = try XCTUnwrap(
			nativeBob.pqPendingOutbound(),
			"pendingSideBand alone (left untouched here) is what pqPendingOutbound reads"
		)
		_ = try nativeAlice.pqBootstrapJoin(welcomePrimeSealed)

		// bob offers, alice commits — bob's own apply of that commit is where the blanked
		// `pqInflight` bites.
		_ = try nativeBob.prepareToEncrypt()
		let bobUpd = try nativeBob.encrypt(Data("p6mut-bob-upd".utf8))
		let offered = try Corpus.open(bobUpd.frame, on: &nativeAlice)
		_ = try nativeAlice.queueProposal(digest: offered.queuedProposal.digest)
		XCTAssertTrue(try nativeAlice.prepareToEncrypt().didCommit)
		let aliceCommit = try nativeAlice.encrypt(Data("p6mut-alice-commit".utf8))
		XCTAssertThrowsError(try nativeBob.processIncoming(aliceCommit.frame)) { error in
			XCTAssertEqual(error as? TwoMLSPQSession.TwoMLSError, .sessionNotReady)
		}
		// Retrying changes nothing — the guard is on bob's own blanked state, not the frame —
		// so bob is durably stuck, not racing a transient condition.
		XCTAssertThrowsError(try nativeBob.processIncoming(aliceCommit.frame)) { error in
			XCTAssertEqual(error as? TwoMLSPQSession.TwoMLSError, .sessionNotReady)
		}
	}

	/// The same mutation on the p4 initiator shape has the opposite result: alice migrates
	/// before bob ever responds, so she is still pre-join. Blanking `pendingSideBand` does
	/// not break the heal — native alice's `pqBootstrapBegin()` re-derives the same KP'
	/// bytes from her still-intact identity material and simply restarts the round, unlike
	/// p6's acceptor whose send.pq is already founded and has no "start over" available.
	func testBlankedPendingSideBandDoesNotBreakP4InitiatorHeal() throws {
		var export = try verifiedExport(point: "p4-a3-stalled", side: "initiator")
		export.pendingSideBand = nil
		var nativeAlice = try restore(export)
		var nativeBob = try legacyNative(point: "p4-a3-stalled", side: "acceptor")

		XCTAssertNil(
			nativeAlice.pqPendingOutbound(),
			"the blanked export leaves nothing for native alice's own side-band take")

		// alice restarts the bootstrap — `pqBootstrapBegin` re-derives, it does not re-mint.
		let restarted = try nativeAlice.pqBootstrapBegin()
		let welcomePrime = try nativeBob.pqBootstrapRespond(restarted.frame).frame
		_ = try nativeAlice.pqBootstrapJoin(welcomePrime)
		XCTAssertTrue(
			nativeAlice.isFullyEstablished, "the restarted round completes normally")

		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: "p4mut")
		XCTAssertFalse(
			nativeAlice.myPQTurn, "the discharge passes the turn away from alice")
		XCTAssertTrue(nativeBob.myPQTurn, "the discharge passes the turn to bob")
	}

	/// The p4 initiator shape, blanking only `pqInflight`. Also harmless: `pqBootstrapJoin`
	/// only reads `bootstrapKPSecret`/`pendingProposal`, and clears `pqInflight` itself on
	/// ordinary completion regardless of what the export carried. Contrast p6's acceptor,
	/// where the peer applying an incoming bind is what reads `pqInflight` — here alice
	/// joins and commits the discharge herself, never on the receiving end of that gate.
	func testBlankedPqInflightDoesNotBreakP4InitiatorHeal() throws {
		var export = try verifiedExport(point: "p4-a3-stalled", side: "initiator")
		export.pqInflight = nil
		var nativeAlice = try restore(export)
		var nativeBob = try legacyNative(point: "p4-a3-stalled", side: "acceptor")

		let sealedKp = try XCTUnwrap(
			nativeAlice.pqPendingOutbound(),
			"pendingSideBand alone (left untouched here) is what pqPendingOutbound reads"
		)
		let welcomePrime = try nativeBob.pqBootstrapRespond(sealedKp).frame
		_ = try nativeAlice.pqBootstrapJoin(welcomePrime)
		XCTAssertTrue(
			nativeAlice.isFullyEstablished,
			"blanking pqInflight alone did not break the heal")

		try commitRound(binder: &nativeAlice, peer: &nativeBob, tag: "p4mut2")
		XCTAssertFalse(
			nativeAlice.myPQTurn, "the discharge passes the turn away from alice")
		XCTAssertTrue(nativeBob.myPQTurn, "the discharge passes the turn to bob")
	}

	// MARK: - Helpers

	/// The epoch of `session`'s receive-side PQ group: the tree the peer's owed bind advances.
	private func recvPQEpoch(of session: Native) -> UInt64 {
		session.recvGroup?.pq?.context.epoch ?? 0
	}

	/// `peer` offers an Upd, `binder` queues and commits it, and `peer` applies the commit.
	private func commitRound(
		binder: inout Native, peer: inout Native, tag: String,
		file: StaticString = #filePath, line: UInt = #line
	) throws {
		_ = try peer.prepareToEncrypt()
		let upd = try peer.encrypt(Data("\(tag)-upd".utf8))
		let offered = try Corpus.open(upd.frame, on: &binder, file: file, line: line)
		_ = try binder.queueProposal(digest: offered.queuedProposal.digest)
		XCTAssertTrue(
			try binder.prepareToEncrypt().didCommit, "\(tag): the fold should commit",
			file: file, line: line)
		let commit = try binder.encrypt(Data("\(tag)-commit".utf8))
		let applied = try Corpus.open(
			commit.frame, on: &peer, expecting: "\(tag)-commit", file: file, line: line)
		XCTAssertTrue(
			applied.didApplyRemoteCommit,
			"\(tag): the peer should see the commit applied",
			file: file, line: line)
	}
}

/// Same suite, against the older v0.15.0 fixtures (binding contract 32, session archive
/// layout 3) — every inherited `test...` method above runs again here, unmodified.
@available(macOS 26, iOS 26, *)
final class LegacyRowFixtureTestsV015: LegacyRowFixtureTests {
	override class var fixtureVersion: String { "v0.15.0" }
}

/// Same suite, against the v0.21.0 fixtures.
@available(macOS 26, iOS 26, *)
final class LegacyRowFixtureTestsV021: LegacyRowFixtureTests {
	override class var fixtureVersion: String { "v0.21.0" }
}
