import XCTest

/// Every frozen row a shipped release wrote (sessions and invitations, v0.15.0 through
/// v0.21.0) restores through the archive readers, exports, and mints a native archive.
final class CorpusReaderTests: XCTestCase {
	func testEverySessionRowRestoresExportsAndMints() throws {
		throw XCTSkip("not yet implemented")
	}

	func testEveryInvitationRestoresExportsAndMints() throws {
		throw XCTSkip("not yet implemented")
	}

	/// Consumers key stored rows by this id, so it must match what the writing
	/// release reported. Only v0.21.0 captures record it.
	func testSendGroupIdMatchesCapturedId() throws {
		throw XCTSkip("not yet implemented")
	}
}
