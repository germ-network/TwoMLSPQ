import Foundation
import TwoMLSPQBinding
import XCTest

/// Writes `stale-checkpoint/` into the corpus when `TWOMLSPQ_RECORD_CORPUS` is set: a session's
/// checkpoint from before a PQ round paired with the core written after it. The two disagree
/// about the PQ epoch, so `restore` must refuse the pair; `fresh.json` is the matching pair.
@available(macOS 26, iOS 26, *)
final class StaleCheckpointCapture: XCTestCase {
	private final class Pushes: ArchiveSink, @unchecked Sendable {
		private let lock = NSLock()
		private var pushed: [(seq: UInt64, kind: BlobKind, bytes: Data)] = []

		func persist(seq: UInt64, kind: BlobKind, archive: Data) {
			lock.lock()
			defer { lock.unlock() }
			pushed.append((seq, kind, archive))
		}

		func latest(_ kind: BlobKind) -> (seq: UInt64, bytes: Data)? {
			lock.lock()
			defer { lock.unlock() }
			return pushed.last { $0.kind == kind }.map { ($0.seq, $0.bytes) }
		}

		var checkpointSeqs: [UInt64] {
			lock.lock()
			defer { lock.unlock() }
			return pushed.filter { $0.kind == .checkpoint }.map(\.seq)
		}
	}

	private struct Row: Codable {
		var core: Data?
		var checkpoint: Data
	}

	func testCaptureStaleCheckpointPair() throws {
		guard let root = CorpusRecorder.outputDirectory else {
			throw XCTSkip("TWOMLSPQ_RECORD_CORPUS not set")
		}
		let pair = try RustSessionTestHelpers.bornDedicatedSessionPairAtDischarge()
		let pushes = Pushes()
		try pair.alice.installSink(sink: pushes)
		let oldCheckpoint = try XCTUnwrap(pushes.latest(.checkpoint)).bytes

		_ = try pair.bob.prepareToEncrypt(proposing: nil)
		let opener = try pair.bob.encrypt(appMessage: Data("ratchet-open".utf8))
		_ = try pair.alice.processIncoming(ciphertext: opener.cipherText)
		let sealedEk = try XCTUnwrap(pair.bob.pqPendingOutbound(sealing: .fresh))
		let openedEk = try XCTUnwrap(try pair.alice.openIncoming(blob: sealedEk))
		try pair.alice.pqRatchetRespond(ekMsg: openedEk.frame)
		let sealedCt = try XCTUnwrap(pair.alice.pqTakePendingOutbound())
		let openedCt = try XCTUnwrap(try pair.bob.openIncoming(blob: sealedCt))
		try pair.bob.pqRatchetBind(ctMsg: openedCt.frame)
		try RustSessionTestHelpers.committingRound(binder: pair.bob, peer: pair.alice)
		try RustSessionTestHelpers.rustSay(pair.alice, "post-rekey", deliverTo: pair.bob)

		let newCheckpoint = try XCTUnwrap(pushes.latest(.checkpoint))
		let newCore = try XCTUnwrap(pushes.latest(.core)).bytes
		XCTAssertGreaterThan(
			Set(pushes.checkpointSeqs).count, 1,
			"the PQ round must have pushed a new checkpoint")
		XCTAssertNotEqual(oldCheckpoint, newCheckpoint.bytes)

		let fresh = Row(core: newCore, checkpoint: newCheckpoint.bytes)
		let stale = Row(core: newCore, checkpoint: oldCheckpoint)
		XCTAssertNoThrow(try restore(fresh), "positive control: the matching pair restores")
		XCTAssertThrowsError(try restore(stale)) { error in
			guard case TwoMlsPqError.ArchiveInvalid = error else {
				return XCTFail("expected ArchiveInvalid, got \(error)")
			}
		}

		let directory = root.appendingPathComponent("stale-checkpoint")
		try FileManager.default.createDirectory(
			at: directory, withIntermediateDirectories: true)
		try JSONEncoder().encode(fresh).write(
			to: directory.appendingPathComponent("fresh.json"))
		try JSONEncoder().encode(stale).write(
			to: directory.appendingPathComponent("stale.json"))
	}

	private func restore(_ row: Row) throws -> TwoMlsPqSession {
		try TwoMlsPqSession.restore(
			core: row.core.map { Archive(bytes: $0) },
			checkpoint: Archive(bytes: row.checkpoint))
	}
}
