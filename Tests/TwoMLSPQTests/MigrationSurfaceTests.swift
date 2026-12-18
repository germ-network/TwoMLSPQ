import Foundation
import TwoMLSPQ
import XCTest

/// The package's whole supported wrapper surface, each member called once on a frozen row.
final class MigrationSurfaceTests: XCTestCase {
	private func resource(_ name: String) throws -> Data {
		let url = try XCTUnwrap(
			Bundle.module.url(
				forResource: name, withExtension: "json", subdirectory: "Resources")
		)
		return try Data(contentsOf: url)
	}

	func testAllowlistedWrapperSurfaceReadsAFrozenRow() throws {
		// `PQSession.Persisted` keeps its Codable shape, and the wrapper restores a row a
		// shipped release wrote.
		let persisted = try JSONDecoder().decode(
			PQSession.Persisted.self, from: try resource("session-v0.21.0-initiator"))
		XCTAssertFalse(persisted.checkpoint.isEmpty)
		let session = try PQSession(persisted: persisted)
		// Rows are keyed by the classical id: p3-steady's recorded initiator `sendGroupId`.
		let classicalId = try XCTUnwrap(
			Data(base64Encoded: "ej5u80IlL3CA5+GKBOUkqVceMfTBmMVQd4uG9SijqyQ="))
		XCTAssertEqual(session.localSessionId, classicalId)

		// The export is what `SessionMigrator.mint` consumes.
		let export = try session.migrationExport()
		XCTAssertTrue(export.initiated)
		XCTAssertNotNil(export.recvGroup)

		// A row the wrapper cannot restore is discarded, never half-read.
		var torn = persisted
		torn.checkpoint = Data(torn.checkpoint.prefix(torn.checkpoint.count / 2))
		XCTAssertThrowsError(try PQSession(persisted: torn)) { error in
			XCTAssertEqual((error as? SessionError)?.code, .archiveInvalid)
		}

		// `PQInvitationArchive` keeps its Codable shape too.
		let archive = try JSONDecoder().decode(
			PQInvitationArchive.self, from: try resource("invitation-v0.21.0"))
		let invitation = try PQInvitation(persisted: archive)
		let invitationExport = try invitation.migrationExport()
		XCTAssertNotNil(invitationExport.identity)
	}
}
