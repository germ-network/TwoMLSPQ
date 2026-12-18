import Foundation
import MLSCrypto
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import TwoMLSPQSession
import XCTest

/// Every frozen row a shipped release wrote (sessions and invitations, v0.15.0 through
/// v0.21.0) restores through the archive readers, exports, and mints a native archive.
@available(macOS 26, iOS 26, *)
final class CorpusReaderTests: XCTestCase {
	private let classicalProvider = SwiftCryptoProvider().cipherSuiteProvider(
		for: .curve25519ChaCha)!
	private let pqProvider = MLKEM768CipherSuiteProvider()

	private struct Row: Codable {
		var core: Data?
		var checkpoint: Data
	}

	private struct InvitationRow: Codable {
		var bytes: Data
	}

	private struct StoredInvitation: Codable {
		var persisted: Data
		var currentPublicKeyPackage: Data
	}

	private struct Index: Decodable {
		struct Scenario: Decodable {
			var path: String
			var rows: [String: String]
		}
		var bindingContractVersion: UInt64
		var points: [String]
		var scenarios: [Scenario]
		var stale: String
		var rustMigration: [String]
		var invitations: [String: [String]]
	}

	private struct ScenarioMeta: Decodable {
		var steps: Int
		var freezeStep: [String: Int]
		var sendGroupId: [String: Data]
		var bindingContractVersion: UInt64
		var kind: [String: String]
	}

	private struct Frame: Decodable {
		var step: Int
		var sender: String
		var receiver: String
		var api: String
		var bytes: Data
		var expected: String
	}

	private struct PointsMeta: Decodable {
		struct Side: Decodable { var sendGroupId: Data? }
		struct Point: Decodable {
			var initiator: Side
			var acceptor: Side
		}
		var points: [String: Point]
	}

	private let fixtures = Bundle.module.resourceURL!.appendingPathComponent("Fixtures")

	private func load<T: Decodable>(_ type: T.Type, _ components: String...) throws -> T {
		let url = components.reduce(fixtures) { $0.appendingPathComponent($1) }
		return try JSONDecoder().decode(T.self, from: Data(contentsOf: url))
	}

	private func index() throws -> Index { try load(Index.self, "v0.21.0", "INDEX.json") }

	private func restore(_ row: Row) throws -> TwoMlsPqSession {
		try TwoMlsPqSession.restore(
			core: row.core.map { Archive(bytes: $0) },
			checkpoint: Archive(bytes: row.checkpoint))
	}

	/// Every session row in the corpus, labelled by where it lives.
	private func sessionRows() throws -> [(label: String, row: Row)] {
		let index = try index()
		var rows: [(String, Row)] = []
		for version in ["v0.15.0", "v0.16.0", "v0.21.0"] {
			let points =
				version == "v0.21.0"
				? index.points
				: try fileNames(fixtures.appendingPathComponent(version)).filter {
					$0.hasPrefix("p")
				}
			for point in points {
				for side in ["initiator", "acceptor"] {
					rows.append(
						(
							"\(version)/\(point)/\(side)",
							try load(
								Row.self, version, point,
								"\(side).json")
						))
				}
			}
		}
		for scenario in index.scenarios {
			for (name, kind) in scenario.rows.sorted(by: { $0.key < $1.key })
			where kind == "session" {
				rows.append(
					(
						"v0.21.0/\(scenario.path)/\(name)",
						try load(
							Row.self, "v0.21.0", scenario.path,
							"\(name).json")
					))
			}
		}
		rows.append(
			(
				"v0.21.0/\(index.stale)/fresh",
				try load(Row.self, "v0.21.0", index.stale, "fresh.json")
			))
		return rows
	}

	private func fileNames(_ directory: URL) throws -> [String] {
		try FileManager.default.contentsOfDirectory(atPath: directory.path).sorted()
	}

	func testEverySessionRowRestoresExportsAndMints() throws {
		let rows = try sessionRows()
		XCTAssertGreaterThan(rows.count, 200)
		for (label, row) in rows {
			do {
				let export = try restore(row).migrationExport()
				let minted = try SessionMigrator.mint(
					kind: .checkpoint, from: export,
					classicalProvider: classicalProvider, pqProvider: pqProvider
				)
				_ = try TwoMLSPQSession.TwoMLSSession.restore(
					core: nil, checkpoint: minted.archive,
					classicalProvider: classicalProvider, pqProvider: pqProvider
				)
			} catch {
				XCTFail("\(label): \(error)")
			}
		}
	}

	func testEveryInvitationRestoresExportsAndMints() throws {
		let index = try index()
		var archives: [(String, Data)] = []
		for (version, names) in index.invitations.sorted(by: { $0.key < $1.key }) {
			for name in names {
				let stored = try load(
					StoredInvitation.self, "invitations", version, name)
				archives.append(("\(version)/\(name)", stored.persisted))
			}
		}
		for scenario in index.scenarios {
			for (name, kind) in scenario.rows where kind == "invitation" {
				let row = try load(
					InvitationRow.self, "v0.21.0", scenario.path, "\(name).json"
				)
				archives.append(("\(scenario.path)/\(name)", row.bytes))
			}
		}
		XCTAssertGreaterThan(archives.count, 8)
		for (label, bytes) in archives {
			do {
				let export = try TwoMlsPqInvitation.restore(archive: bytes)
					.migrationExport()
				let minted = try InvitationMigrator.mintArchive(from: export)
				_ = try TwoMLSPQSession.Invitation.restore(
					archive: minted, classicalProvider: classicalProvider,
					pqProvider: pqProvider)
			} catch {
				XCTFail("\(label): \(error)")
			}
		}
	}

	/// Consumers key stored rows by this id, so it must match what the writing
	/// release reported. Only v0.21.0 captures record it.
	func testSendGroupIdMatchesCapturedId() throws {
		let index = try index()
		var checked = 0
		let pointsMeta = try load(PointsMeta.self, "v0.21.0", "meta.json")
		for point in index.points {
			for (side, recorded) in [
				("initiator", pointsMeta.points[point]?.initiator.sendGroupId),
				("acceptor", pointsMeta.points[point]?.acceptor.sendGroupId),
			] {
				let row = try load(Row.self, "v0.21.0", point, "\(side).json")
				XCTAssertEqual(
					try restore(row).sendGroupId()?.classical.bytes,
					try XCTUnwrap(recorded),
					"\(point)/\(side)")
				checked += 1
			}
		}
		for scenario in index.scenarios {
			let meta = try load(
				ScenarioMeta.self, "v0.21.0", scenario.path, "meta.json")
			for (name, kind) in scenario.rows where kind == "session" {
				let row = try load(
					Row.self, "v0.21.0", scenario.path, "\(name).json")
				XCTAssertEqual(
					try restore(row).sendGroupId()?.classical.bytes,
					try XCTUnwrap(meta.sendGroupId[name]),
					"\(scenario.path)/\(name)")
				checked += 1
			}
		}
		XCTAssertGreaterThan(checked, 200)
	}

	/// The index names every capture directory on disk, every party was frozen, and no frame
	/// postdates its sender's freeze point (a later frame could not be replayed).
	func testIndexIsCompleteAndFramesPrecedeFreezePoints() throws {
		let index = try index()
		XCTAssertEqual(index.bindingContractVersion, 36)
		let indexed = Set(index.scenarios.map(\.path))
		var onDisk = Set<String>()
		let skipped = Set(index.points + [index.stale, "rust-migration"])
		let root = fixtures.appendingPathComponent("v0.21.0")
		for suite in try fileNames(root) {
			var isDirectory: ObjCBool = false
			let url = root.appendingPathComponent(suite)
			guard
				FileManager.default.fileExists(
					atPath: url.path, isDirectory: &isDirectory),
				isDirectory.boolValue, !skipped.contains(suite)
			else { continue }
			for test in try fileNames(url) { onDisk.insert("\(suite)/\(test)") }
		}
		XCTAssertEqual(indexed, onDisk)
		XCTAssertEqual(
			Set(index.rustMigration),
			Set(try fileNames(root.appendingPathComponent("rust-migration"))))

		for scenario in index.scenarios {
			let meta = try load(
				ScenarioMeta.self, "v0.21.0", scenario.path, "meta.json")
			let frames = try load([Frame].self, "v0.21.0", scenario.path, "frames.json")
			XCTAssertEqual(meta.bindingContractVersion, 36, scenario.path)
			XCTAssertEqual(Set(scenario.rows.keys), Set(meta.kind.keys), scenario.path)
			let files = Set(
				try fileNames(root.appendingPathComponent(scenario.path)).filter {
					$0.hasSuffix(".json")
				})
			XCTAssertEqual(
				files,
				Set(scenario.rows.keys.map { "\($0).json" }).union([
					"frames.json", "meta.json",
				]), scenario.path)
			let live = scenario.rows.keys.filter { meta.freezeStep[$0] != nil }
			XCTAssertEqual(
				Set(live), Set(meta.freezeStep.keys),
				"\(scenario.path): a party has no row")
			XCTAssertEqual(
				frames.map(\.step), Array(frames.map(\.step).sorted()),
				scenario.path)
			for frame in frames {
				if let receiverFrozen = meta.freezeStep[frame.receiver] {
					XCTAssertGreaterThanOrEqual(
						frame.step, receiverFrozen,
						"\(scenario.path): \(frame.receiver)'s row already holds this frame"
					)
				}
				if let frozen = meta.freezeStep[frame.sender] {
					XCTAssertLessThan(
						frame.step, frozen,
						"\(scenario.path): \(frame.sender) sent after its freeze point"
					)
				}
				XCTAssertLessThan(frame.step, meta.steps, scenario.path)
			}
		}
	}
}
