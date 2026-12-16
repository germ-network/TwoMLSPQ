//
//  PersistenceRelayTests.swift
//  TwoMLSPQ
//
//  The crate queues persistence blobs instead of calling a foreign sink; the wrapper
//  drains them into the installed `PersistenceSink` before each mutating call returns.
//  These pin that hosts still see every blob, in seq order, synchronously.
//

import CommProtocol
import Foundation
import Testing
import TwoMLSPQ

final class RecordingPersistenceSink: PersistenceSink, @unchecked Sendable {
	private let lock = NSLock()
	private var blobs: [(seq: UInt64, slot: PersistedSlot, bytes: Data)] = []

	func persist(seq: UInt64, slot: PersistedSlot, bytes: Data) {
		lock.withLock { blobs.append((seq, slot, bytes)) }
	}

	var all: [(seq: UInt64, slot: PersistedSlot, bytes: Data)] {
		lock.withLock { blobs }
	}

	func latest(_ slot: PersistedSlot) -> Data? {
		all.filter { $0.slot == slot }.max { $0.seq < $1.seq }?.bytes
	}
}

struct PersistenceRelayTests {
	@Test func sinksReceiveEveryBlobBeforeTheCallReturns() throws {
		let local = try ClientWrapper()
		let remote = try ClientWrapper()
		let (localSession, welcome, myKeyPackage, bootstrapKpCommitment) =
			try local.client.reply(
				keyPackageMessage: remote.currentInvitation.encodedKeyPackage)

		// Invitation: a baseline checkpoint on install, then one per successful receive.
		let invitationSink = RecordingPersistenceSink()
		try remote.currentInvitation.installSink(invitationSink)
		#expect(invitationSink.all.map(\.seq) == [0])
		let (remoteSession, _) = try remote.currentInvitation.receive(
			sendGroupWelcome: welcome,
			remoteKeyPackage: myKeyPackage,
			bootstrapKpCommitment: bootstrapKpCommitment,
			remoteClientId: try local.clientId,
			welcomeToken: WelcomeToken(PQDigest.over(welcome)),
			stapledMessage: nil,
			newClientId: nil)
		#expect(invitationSink.all.map(\.seq) == [0, 1])
		#expect(invitationSink.all.allSatisfy { $0.slot == .checkpoint })

		// Session: the baseline checkpoint lands inside `installSink`; a second install fails
		// and delivers nothing.
		let sink = RecordingPersistenceSink()
		try localSession.installSink(sink)
		#expect(sink.all.map(\.slot) == [.checkpoint])
		#expect(sink.all.last?.seq == localSession.stateSeq)
		let spare = RecordingPersistenceSink()
		#expect(throws: SessionError.self) { try localSession.installSink(spare) }
		#expect(spare.all.isEmpty)

		// Every mutating call delivers its blobs before returning, seq-ordered and current.
		try remoteSession.send(to: localSession)
		try localSession.exchange(with: remoteSession)
		let seqs = sink.all.map(\.seq)
		#expect(seqs.count > 1)
		#expect(seqs == seqs.sorted())
		#expect(seqs.last == localSession.stateSeq)

		// The delivered slots restore a session that keeps talking.
		let restored = try PQSession(
			persisted: .init(
				core: sink.latest(.core),
				checkpoint: try #require(sink.latest(.checkpoint))))
		try restored.exchange(with: remoteSession)
	}
}
