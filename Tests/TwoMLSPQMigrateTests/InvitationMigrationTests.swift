import Foundation
import MLSCrypto
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import XCTest

// Testable only to read the minted archive's consumed-remote set, which has no public reader.
@testable import TwoMLSPQSession

// The invitation migration proof from frozen rows: an invitation a shipped release wrote is
// restored, migrated to a native archive, restored natively, and opens the recorded §A.1
// envelope. Runs on macOS 26 with the CryptoKit provider build (the PQ 96-byte
// integrityCheckedRepresentation is seed-bearing and genuinely reconstructs under CryptoKit
// only).
//
// Suite note: `two_mls_pq` type names collide with this package's wrapper names, so FFI
// record types are module-qualified throughout.

@available(macOS 26, iOS 26, *)
final class InvitationMigrationTests: XCTestCase {
	private typealias Corpus = FrozenCorpus

	private func nativeInvitation(from export: TwoMLSPQBinding.MigrationExport) throws
		-> TwoMLSPQSession.Invitation
	{
		try TwoMLSPQSession.Invitation.restore(
			archive: try InvitationMigrator.mintArchive(from: export),
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
	}

	// MARK: open

	func testMigratedInvitationOpensSameEnvelope() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.invitationExport(
			try capture.invitationArchive("invitation"))
		let native = try nativeInvitation(from: export)

		// A §A.1 establishment envelope sealed to the invitation's published key package
		// when it was recorded (a fresh ML-KEM encapsulation per seal, so it is recorded
		// rather than re-sealed). The migrated invitation opens it.
		let envelope = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(envelope.expected, "establishment appPayload=differential payload")
		guard case .establishment(let nativeFrame) = try native.openInitial(envelope.bytes)
		else {
			XCTFail("open was not an establishment frame")
			return
		}
		XCTAssertEqual(nativeFrame.appPayload, Data("differential payload".utf8))

		// Publication continuity: the migrated invitation re-publishes the SAME key packages
		// (the native halves decode from — and re-encode to — the export's bare bytes), so a
		// peer holding the pre-migration KP keeps resolving this identity.
		let nativeKP = try XCTUnwrap(native.combinerKeyPackage)
		let identity = try XCTUnwrap(export.identity)
		XCTAssertEqual(try nativeKP.classical.mlsEncoded(), identity.classicalKeyPackage)
		XCTAssertEqual(try nativeKP.pq.mlsEncoded(), identity.pqKeyPackage)
	}

	// MARK: spent single-use

	func testSpentSingleUseMigratesToIdentityNilArchive() throws {
		// A single-use invitation consumed through a real establishment (the only path that
		// spends it), then migrated: `identity == nil`, and the restored native invitation
		// fails `openInitial` cleanly.
		let capture = try Corpus.capture(self)
		let export = try Corpus.invitationExport(try capture.invitationArchive("bob"))
		XCTAssertNil(export.identity)

		let native = try nativeInvitation(from: export)
		XCTAssertNil(native.combinerKeyPackage)
		XCTAssertThrowsError(try native.openInitial(Data([0x07]))) { error in
			XCTAssertEqual(error as? TwoMLSError, .invitationSpent)
		}
	}

	// MARK: routing tables survive

	func testRoutingTablesSurviveMigration() throws {
		// A last-resort invitation with a real accepted welcome: spawned/processed/bootstrap/
		// consumed all populate. The restored native invitation must resolve the same
		// receive-group classical ids.
		let capture = try Corpus.capture(self)
		let export = try Corpus.invitationExport(try capture.invitationArchive("bob"))

		XCTAssertEqual(export.consumedRemotes.count, 1)
		XCTAssertEqual(export.forwardTable.count, 1)
		XCTAssertEqual(export.processedWelcomes.count, 1)
		XCTAssertEqual(export.bootstrapRouting.count, 1)
		XCTAssertEqual(export.stateSeq, 1)

		let expectedGroupID = try capture.note("receiveGroupId")
		let native = try nativeInvitation(from: export)
		XCTAssertEqual(
			native.forwardGroupID(spawnToken: try capture.note("spawnToken")),
			expectedGroupID)
		XCTAssertEqual(
			native.processedWelcomeGroupID(welcome: try capture.note("welcome")),
			expectedGroupID)
		XCTAssertEqual(
			native.bootstrapKPGroupID(kpFrame: try capture.note("bootstrapKPFrame")),
			expectedGroupID)

		let minted = try InvitationMigrator.mintArchive(from: export)
		XCTAssertEqual(
			Set(try minted.decode(InvitationArchive.self).consumedRemotes),
			Set(export.consumedRemotes))
	}

	// MARK: mutation-verify

	func testPerturbedSecretIsRejectedAtMint() throws {
		// Flip one byte of an exported secret: the mint must fail LOUDLY (`.archiveInvalid`),
		// proving the test detects a bad export/map rather than merely that something decoded.
		let capture = try Corpus.capture(self)
		let export = try Corpus.invitationExport(
			try capture.invitationArchive("invitation"))
		var identity = try XCTUnwrap(export.identity)
		// A middle byte: X25519 clamps byte 0's low bits away, so a flip there could survive
		// clamping-adjacent to the original scalar.
		identity.classicalInitSecretKey[16] ^= 0xFF
		var perturbed = export
		perturbed.identity = identity

		XCTAssertThrowsError(try InvitationMigrator.mintArchive(from: perturbed)) { error in
			XCTAssertEqual(error as? TwoMLSError, .archiveInvalid)
		}
		// The unperturbed export still mints — the rejection is the mutation, not a broken
		// fixture.
		XCTAssertNoThrow(try InvitationMigrator.mintArchive(from: export))
	}

	// MARK: - Every shipped release's invitation rows

	private struct StoredInvitation: Decodable {
		var persisted: Data
		var currentPublicKeyPackage: Data
	}

	/// An invitation row a release wrote — an anchor, a card, or a spent card — migrates to
	/// a native invitation that re-publishes the key package the release had published, or
	/// refuses `openInitial` when the row was already spent.
	func testFrozenInvitationRowsRepublishTheirKeyPackages() throws {
		let directory = Corpus.root.appendingPathComponent("invitations")
		var checked = 0
		for version in ["v0.15.0", "v0.16.0", "v0.21.0"] {
			let versionDirectory = directory.appendingPathComponent(version)
			let names = try FileManager.default.contentsOfDirectory(
				atPath: versionDirectory.path
			).filter { $0.hasSuffix("-invitation.json") }.sorted()
			XCTAssertGreaterThanOrEqual(names.count, 2, version)
			for name in names {
				let stored = try JSONDecoder().decode(
					StoredInvitation.self,
					from: Data(
						contentsOf: versionDirectory.appendingPathComponent(
							name)))
				let export = try Corpus.invitationExport(stored.persisted)
				let native = try nativeInvitation(from: export)
				if let identity = export.identity {
					let published = try decodeCombinerKeyPackage(
						bytes: stored.currentPublicKeyPackage)
					let nativeKP = try XCTUnwrap(
						native.combinerKeyPackage, "\(version)/\(name)")
					XCTAssertEqual(
						try nativeKP.classical.mlsEncoded(),
						identity.classicalKeyPackage,
						"\(version)/\(name)")
					XCTAssertEqual(
						try nativeKP.pq.mlsEncoded(), identity.pqKeyPackage,
						"\(version)/\(name)")
					// The release's published form wraps the same bare bytes in an MLSMessage frame.
					XCTAssertTrue(
						published.classical.suffix(
							identity.classicalKeyPackage.count
						)
						.elementsEqual(identity.classicalKeyPackage),
						"\(version)/\(name): classical")
					XCTAssertTrue(
						published.pq.suffix(identity.pqKeyPackage.count)
							.elementsEqual(identity.pqKeyPackage),
						"\(version)/\(name): pq")
				} else {
					XCTAssertNil(
						native.combinerKeyPackage, "\(version)/\(name)")
					XCTAssertThrowsError(
						try native.openInitial(Data([0x07])),
						"\(version)/\(name)"
					) { error in
						XCTAssertEqual(
							error as? TwoMLSError, .invitationSpent)
					}
				}
				checked += 1
			}
		}
		XCTAssertEqual(checked, 7)
	}
}
