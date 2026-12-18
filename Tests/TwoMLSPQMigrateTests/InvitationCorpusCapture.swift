import Foundation
import TwoMLSPQBinding
import XCTest

/// Writes `v0.21.0` invitation fixtures into `TWOMLSPQ_RECORD_INVITATIONS`, in the shape the
/// `v0.15.0` and `v0.16.0` fixtures have: a long-lived anchor invitation, a single-use card
/// invitation, and that card after it was spent.
@available(macOS 26, iOS 26, *)
final class InvitationCorpusCapture: XCTestCase {
	private final class Sink: ArchiveSink, @unchecked Sendable {
		private let lock = NSLock()
		private var latest: Data?

		func persist(seq: UInt64, kind: BlobKind, archive: Data) {
			lock.lock()
			defer { lock.unlock() }
			latest = archive
		}

		var bytes: Data? {
			lock.lock()
			defer { lock.unlock() }
			return latest
		}
	}

	private struct Stored: Codable {
		var persisted: Data
		var currentPublicKeyPackage: Data
	}

	func testCaptureInvitations() throws {
		guard
			let path = ProcessInfo.processInfo.environment[
				"TWOMLSPQ_RECORD_INVITATIONS"]
		else { throw XCTSkip("TWOMLSPQ_RECORD_INVITATIONS not set") }
		let directory = URL(fileURLWithPath: path)
		try FileManager.default.createDirectory(
			at: directory, withIntermediateDirectories: true)
		let encoder = JSONEncoder()
		encoder.outputFormatting = [.prettyPrinted, .sortedKeys]

		let anchorId = Data("anchor-client-id-v0.21.0".utf8)
		let cardId = Data("card-client-id-v0.21.0".utf8)

		let anchorArchive = try TwoMlsPqPrincipal(clientId: anchorId).generateInvitation(
			lastResort: true)
		let anchor = try TwoMlsPqInvitation.restore(archive: anchorArchive)
		try encoder.encode(
			Stored(
				persisted: anchorArchive,
				currentPublicKeyPackage: encodeCombinerKeyPackage(
					keyPackage: anchor.combinerKeyPackage()))
		).write(to: directory.appendingPathComponent("anchor-invitation.json"))

		let cardArchive = try TwoMlsPqPrincipal(clientId: cardId).generateInvitation(
			lastResort: false)
		let card = try TwoMlsPqInvitation.restore(archive: cardArchive)
		let cardKeyPackage = encodeCombinerKeyPackage(keyPackage: card.combinerKeyPackage())
		try encoder.encode(
			Stored(persisted: cardArchive, currentPublicKeyPackage: cardKeyPackage)
		).write(to: directory.appendingPathComponent("card-invitation.json"))

		let spentCard = try TwoMlsPqInvitation.restore(archive: cardArchive)
		let sink = Sink()
		try spentCard.installSink(sink: sink)
		let alice = try TwoMlsPqPrincipal(clientId: Data("spender-client-id".utf8))
		let session = try TwoMlsPqSession.initiate(
			client: alice, theirKeyPackage: spentCard.combinerKeyPackage(),
			appBinding: nil)
		let welcome = try XCTUnwrap(session.initialWelcome())
		let commitment = try XCTUnwrap(session.bootstrapKpCommitment())
		_ = try spentCard.receive(
			welcome: welcome,
			theirClassicalKeyPackage: alice.generateKeyPackage(
				suite: .init(value: 0x0003)),
			bootstrapKpCommitment: commitment, spawnToken: Data("spent-spawn".utf8),
			newClientId: nil, expectedRemote: nil, expectedAppBinding: nil)
		let spent = try XCTUnwrap(sink.bytes)
		XCTAssertNil(
			try TwoMlsPqInvitation.restore(archive: spent).migrationExport().identity)
		try encoder.encode(
			Stored(persisted: spent, currentPublicKeyPackage: cardKeyPackage)
		)
		.write(to: directory.appendingPathComponent("card-spent-invitation.json"))

		let ids: [String: String] = [
			"anchorClientId_helloAgentKeyWireFormat_base64":
				anchorId.base64EncodedString(),
			"cardClientId_agentKeyWireFormat_base64": cardId.base64EncodedString(),
		]
		try encoder.encode(ids).write(to: directory.appendingPathComponent("ids.json"))
		let meta: [String: String] = [
			"generatorCommit": "41d4a2c", "bindingContractVersion": "36",
			"shapes":
				"anchor-invitation: last-resort, unspent. card-invitation: single-use, unspent. card-spent-invitation: the card after receive (identity is nil).",
		]
		try encoder.encode(meta).write(to: directory.appendingPathComponent("meta.json"))
	}
}
