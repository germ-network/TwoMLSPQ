import Foundation
import MLSCrypto
import TwoMLSPQBinding
import TwoMLSPQCrypto
import TwoMLSPQMigrate
import TwoMLSPQSession
import XCTest

// A NON-dedicated acceptor that never drains `pendingOutbound()` exports fine even BEFORE
// the initiator has processed anything from it — the acceptor's parked return
// welcome rides `current_staple` until its own first send-group commit, so the initiator
// still joins off the very first ordinary frame. Run from frozen rows, with both sides
// migrated to the native engine. See the module note in
// `rust/two-mls-pq/src/session/migration.rs`.

@available(macOS 26, iOS 26, *)
final class NonDedicatedEarlyExportTests: XCTestCase {
	private typealias Corpus = FrozenCorpus
	private typealias Native = TwoMLSPQSession.TwoMLSSession

	func testMigratedAcceptorsFirstFrameEstablishesMigratedInitiator() throws {
		let capture = try Corpus.capture(
			self, was: "testMigratedAcceptorsFirstFrameEstablishesRustInitiator")

		// Bob's export is taken BEFORE alice has processed anything from him: he never
		// drained `pendingOutbound()`, and alice has not yet joined Group_B.
		let export = try Corpus.export(try capture.row("bob"))
		XCTAssertNil(export.pqLeafCustody, "a non-dedicated acceptor carries no PQ custody")
		XCTAssertNotNil(
			export.joinedWelcomeDigest,
			"bob's own join of Group_A is recorded even though it came via the `welcome:` "
				+ "parameter, not a staple — he needs it to dedup alice's later re-staples"
		)
		var nativeBob = try Native.restore(
			core: nil, checkpoint: try Corpus.mint(export).archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		var nativeAlice = try Corpus.native(capture, "alice")

		// Bob's FIRST frame: its staple is still his birth return-welcome (he has not
		// committed his own send group yet) — delivering it must JOIN alice AND decrypt
		// the app message in the same call.
		_ = try nativeBob.prepareToEncrypt()
		let firstFrame = try nativeBob.encrypt(Data("bob-first".utf8))
		try Corpus.open(firstFrame.frame, on: &nativeAlice, expecting: "bob-first")

		// Messages both ways. Alice has not committed either, so HER frames still re-staple
		// HER OWN birth welcome (Welcome_A) — bob's `recvGroup` is already established
		// (joined via the `welcome:` parameter at `receive`, not a staple), so he must
		// recognize the repeat and skip re-joining (`joinedWelcomeDigest`), just decrypting.
		try Corpus.say(&nativeAlice, "alice-1", to: &nativeBob)
		try Corpus.say(&nativeBob, "bob-2", to: &nativeAlice)

		// A second alice frame, STILL re-stapling Welcome_A (she still has not committed):
		// the dedup must keep holding, not just work once.
		try Corpus.say(&nativeAlice, "alice-2", to: &nativeBob)
	}

	/// Blanking `joinedWelcomeDigest` doesn't break the mint (the field isn't cross-checked
	/// there), but native bob then can't recognize alice's re-stapled birth welcome as an
	/// already-joined repeat, and `processIncoming` throws `.unexpectedWelcome` instead of
	/// decrypting.
	func testNilJoinedWelcomeDigestBreaksTheReStapleDedup() throws {
		let capture = try Corpus.capture(self)
		var export = try Corpus.export(try capture.row("bob"))
		export.joinedWelcomeDigest = nil
		var nativeBob = try Native.restore(
			core: nil, checkpoint: try Corpus.mint(export).archive,
			classicalProvider: Corpus.classicalProvider, pqProvider: Corpus.pqProvider)
		var nativeAlice = try Corpus.native(capture, "alice")

		// Bob's own first frame still establishes alice fine — this direction never
		// consults bob's `joinedWelcomeDigest` (that guards HIS reads of HER re-staples).
		_ = try nativeBob.prepareToEncrypt()
		let firstFrame = try nativeBob.encrypt(Data("bob-first".utf8))
		try Corpus.open(firstFrame.frame, on: &nativeAlice, expecting: "bob-first")

		// Alice's first ordinary frame re-staples her own birth welcome (Welcome_A) — with
		// no `joinedWelcomeDigest` to recognize it, bob's dedup guard fails closed.
		_ = try nativeAlice.prepareToEncrypt()
		let aliceFrame = try nativeAlice.encrypt(Data("alice-1".utf8))
		XCTAssertThrowsError(try nativeBob.processIncoming(aliceFrame.frame)) { error in
			XCTAssertEqual(error as? TwoMLSPQSession.TwoMLSError, .unexpectedWelcome)
		}
	}
}
