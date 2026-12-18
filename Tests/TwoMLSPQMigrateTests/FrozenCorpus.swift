import Foundation
import MLSCrypto
import SecretBytes
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import TwoMLSPQSession
import XCTest

/// Reads the frozen corpus under `Fixtures/`. A Rust party is restored from its row and migrated
/// to the native engine, so every step after its freeze point is native.
@available(macOS 26, iOS 26, *)
struct FrozenCorpus {
	struct Row: Codable {
		var core: Data?
		var checkpoint: Data
	}

	struct Frame: Decodable {
		var step: Int
		var sender: String
		var receiver: String
		var api: String
		var bytes: Data
		var expected: String
	}

	struct Meta: Decodable {
		var steps: Int
		var freezeStep: [String: Int]
		var sendGroupId: [String: Data]
		var notes: [String: Data]
		var kind: [String: String]
	}

	struct Capture {
		let directory: URL
		let meta: Meta
		let frames: [Frame]

		func row(_ name: String) throws -> Row {
			try JSONDecoder().decode(
				Row.self,
				from: Data(
					contentsOf: directory.appendingPathComponent("\(name).json")
				))
		}

		/// The archive bytes of invitation row `name`.
		func invitationArchive(_ name: String) throws -> Data {
			struct InvitationRow: Decodable { var bytes: Data }
			return try JSONDecoder().decode(
				InvitationRow.self,
				from: Data(
					contentsOf: directory.appendingPathComponent("\(name).json")
				)
			).bytes
		}

		func note(_ key: String) throws -> Data {
			try XCTUnwrap(meta.notes[key], "no note \(key)")
		}

		/// Frames `sender` recorded, in order.
		func frames(from sender: String) -> [Frame] {
			frames.filter { $0.sender == sender }
		}
	}

	static let classicalProvider = SwiftCryptoProvider().cipherSuiteProvider(
		for: .curve25519ChaCha)!
	static let pqProvider = MLKEM768CipherSuiteProvider()

	static let root = Bundle.module.resourceURL!.appendingPathComponent("Fixtures")

	/// The capture the test recorded under its own name, or under `was` when it has been renamed.
	static func capture(
		_ test: XCTestCase, was: String? = nil, version: String = "v0.21.0"
	) throws -> Capture {
		let parts = test.name.dropFirst(2).dropLast().split(separator: " ")
		return try capture(
			version: version, suite: String(parts[0]), test: was ?? String(parts[1]))
	}

	static func capture(version: String, suite: String, test: String) throws -> Capture {
		let directory = root.appendingPathComponent(version).appendingPathComponent(suite)
			.appendingPathComponent(test)
		let decoder = JSONDecoder()
		return Capture(
			directory: directory,
			meta: try decoder.decode(
				Meta.self,
				from: Data(
					contentsOf: directory.appendingPathComponent("meta.json"))),
			frames: try decoder.decode(
				[Frame].self,
				from: Data(
					contentsOf: directory.appendingPathComponent("frames.json"))
			))
	}

	/// A legacy point row: `side` is `initiator` or `acceptor`.
	static func pointRow(version: String = "v0.21.0", _ point: String, _ side: String) throws
		-> Row
	{
		try JSONDecoder().decode(
			Row.self,
			from: Data(
				contentsOf: root.appendingPathComponent(version)
					.appendingPathComponent(point).appendingPathComponent(
						"\(side).json")))
	}

	static func invitationExport(_ archive: Data) throws -> MigrationExport {
		try TwoMlsPqInvitation.restore(archive: archive).migrationExport()
	}

	static func restore(_ row: Row) throws -> TwoMlsPqSession {
		try TwoMlsPqSession.restore(
			core: row.core.map { Archive(bytes: $0) },
			checkpoint: Archive(bytes: row.checkpoint))
	}

	/// The Rust export of `row`.
	static func export(_ row: Row) throws -> SessionMigrationExport {
		try restore(row).migrationExport()
	}

	static func mint(
		_ export: SessionMigrationExport, kind: TwoMLSPQSession.BlobKind = .checkpoint
	) throws -> SessionMigrator.MintResult {
		try SessionMigrator.mint(
			kind: kind, from: export, classicalProvider: classicalProvider,
			pqProvider: pqProvider)
	}

	/// `row` migrated to a native session.
	static func native(_ row: Row) throws -> TwoMLSPQSession.TwoMLSSession {
		try TwoMLSPQSession.TwoMLSSession.restore(
			core: nil, checkpoint: try mint(try export(row)).archive,
			classicalProvider: classicalProvider, pqProvider: pqProvider)
	}

	/// `row` migrated to a native session, with the own-offer window the mint returned (a party
	/// that offered a proposal before it froze needs it to open the peer's fold of that offer).
	static func nativeWithWindow(_ capture: Capture, _ name: String) throws -> (
		session: Native, window: SecretArchive?
	) {
		let minted = try mint(try export(try capture.row(name)))
		return (
			try Native.restore(
				core: nil, checkpoint: minted.archive,
				classicalProvider: classicalProvider,
				pqProvider: pqProvider),
			minted.ownOfferWindow?.archive
		)
	}

	static func native(_ capture: Capture, _ name: String) throws
		-> TwoMLSPQSession.TwoMLSSession
	{
		try native(try capture.row(name))
	}

	typealias Native = TwoMLSPQSession.TwoMLSSession

	/// Opens `frame` on `session`, expecting an application message.
	@discardableResult
	static func open(
		_ frame: Data, on session: inout Native, window: SecretArchive? = nil,
		expecting text: String? = nil,
		file: StaticString = #filePath, line: UInt = #line
	) throws -> TwoMLSPQSession.DecryptResult {
		let opened: TwoMLSPQSession.IncomingResult
		do {
			opened = try session.processIncoming(frame)
		} catch TwoMLSPQSession.TwoMLSError.ownOfferWindowRequired {
			opened = try session.processIncoming(
				frame, ownOfferWindow: try XCTUnwrap(window, file: file, line: line)
			)
		}
		guard case .decrypted(let decrypted) = opened else {
			XCTFail(
				"expected a decrypted application frame, got \(opened)", file: file,
				line: line)
			throw CorpusError.unexpectedResult
		}
		if let text {
			XCTAssertEqual(
				decrypted.applicationMessage, Data(text.utf8), file: file,
				line: line)
		}
		return decrypted
	}

	/// `from` sends `text` and `to` opens it. Returns the sender's `.core` archive.
	@discardableResult
	static func say(
		_ from: inout Native, _ text: String, to: inout Native,
		file: StaticString = #filePath, line: UInt = #line
	) throws -> SecretArchive {
		_ = try from.prepareToEncrypt()
		let sent = try from.encrypt(Data(text.utf8))
		try open(sent.frame, on: &to, expecting: text, file: file, line: line)
		return sent.update.archive
	}

	enum CorpusError: Error { case unexpectedResult }
}
