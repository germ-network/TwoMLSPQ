import Foundation
import MLSCrypto
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import TwoMLSPQSession
import XCTest

// Session migration from frozen rows: a Rust session pair, fully established, is restored from
// the corpus, one side is minted into a native archive and restored, and the migrated session
// keeps messaging. The peer is migrated too, so the exchange runs native to native.

@available(macOS 26, iOS 26, *)
final class SessionMigrationTests: XCTestCase {
	private typealias Corpus = FrozenCorpus

	func testMigratedSessionKeepsMessagingWithMigratedPeer() throws {
		let capture = try Corpus.capture(
			self, was: "testMigratedSessionKeepsMessagingWithRustPeer")
		var nativeAlice = try Corpus.native(capture, "alice")
		var nativeBob = try Corpus.native(capture, "bob")

		// The peer's frame, recorded before it was frozen, decrypts on the migrated session.
		let inbound = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(inbound.expected, "bob-to-migrated-alice")
		guard
			case .decrypted(let decrypted) = try nativeAlice.processIncoming(
				inbound.bytes)
		else {
			XCTFail("expected a decrypted application frame")
			return
		}
		XCTAssertEqual(decrypted.applicationMessage, Data(inbound.expected.utf8))

		// Migrated alice replies and the migrated peer opens it.
		_ = try nativeAlice.prepareToEncrypt()
		let reply = try nativeAlice.encrypt(Data("migrated-alice-to-bob".utf8))
		guard case .decrypted(let got) = try nativeBob.processIncoming(reply.frame) else {
			XCTFail("expected a decrypted application frame")
			return
		}
		XCTAssertEqual(got.applicationMessage, Data("migrated-alice-to-bob".utf8))
	}

	func testMintedCoreAndCheckpointReconcile() throws {
		let capture = try Corpus.capture(self)
		let export = try Corpus.export(try capture.row("alice"))

		// Mint both kinds from the ONE export (a core omits the PQ trees; the reconcile
		// splices them from the checkpoint), then restore from the pair as the app's
		// two-slot persistence would.
		let checkpoint = try Corpus.mint(export, kind: .checkpoint).archive
		let core = try Corpus.mint(export, kind: .core).archive
		var nativeAlice = try TwoMLSPQSession.TwoMLSSession.restore(
			core: core, checkpoint: checkpoint,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		var nativeBob = try Corpus.native(capture, "bob")

		let inbound = try XCTUnwrap(capture.frames.first)
		XCTAssertEqual(inbound.expected, "bob-to-reconciled")
		guard
			case .decrypted(let decrypted) = try nativeAlice.processIncoming(
				inbound.bytes)
		else {
			XCTFail("expected a decrypted application frame")
			return
		}
		XCTAssertEqual(decrypted.applicationMessage, Data(inbound.expected.utf8))

		_ = try nativeAlice.prepareToEncrypt()
		let reply = try nativeAlice.encrypt(Data("reconciled-to-bob".utf8))
		guard case .decrypted(let got) = try nativeBob.processIncoming(reply.frame) else {
			XCTFail("expected a decrypted application frame")
			return
		}
		XCTAssertEqual(got.applicationMessage, Data("reconciled-to-bob".utf8))
	}

	func testPerturbedExportFailsLoudly() throws {
		let capture = try Corpus.capture(self)
		var export = try Corpus.export(try capture.row("alice"))
		XCTAssertNoThrow(try Corpus.mint(export), "the unperturbed export mints")

		// Flip one byte of the signing secret: the mint's derive-check must reject it
		// (`.archiveInvalid`), proving the test detects a bad export rather than merely that
		// something decoded.
		export.identity.signingKey[16] ^= 0xFF
		XCTAssertThrowsError(try Corpus.mint(export)) { error in
			XCTAssertEqual(error as? TwoMLSPQSession.TwoMLSError, .archiveInvalid)
		}

		// A corrupted group snapshot must not silently restore-and-decode.
		var torn = try Corpus.export(try capture.row("alice"))
		torn.sendGroup.classical[16] ^= 0xFF
		XCTAssertThrowsError(try Corpus.mint(torn))
	}
}
