import Foundation
import TwoMLSPQBinding
import XCTest

/// Captures the Rust side of a scenario into `<TWOMLSPQ_RECORD_CORPUS>/<Suite>/<test>/`. With the
/// variable unset every method is a no-op, so instrumented tests behave as before.
///
/// A scenario has named parties. A party is frozen when it is about to consume a frame a native
/// engine produced (native output is randomized, so nothing a Rust party does afterwards can be
/// replayed), or at the end of the test if it never does. Frames a Rust party sent before its
/// freeze point are recorded so a native receiver restored from an earlier row can replay them.
final class CorpusRecorder: @unchecked Sendable {
	static let outputDirectory: URL? = ProcessInfo.processInfo
		.environment["TWOMLSPQ_RECORD_CORPUS"].map { URL(fileURLWithPath: $0) }

	private struct FrameRecord: Codable {
		var step: Int
		var sender: String
		var receiver: String
		var api: String
		var bytes: Data
		var expected: String
	}

	private struct Meta: Codable {
		var steps: Int
		var freezeStep: [String: Int]
		var sendGroupId: [String: Data]
		var bindingContractVersion: UInt64
		var notes: [String: Data]
		var kind: [String: String]
	}

	private struct Row: Codable {
		var core: Data?
		var checkpoint: Data
	}

	private struct InvitationRow: Codable {
		var bytes: Data
	}

	private final class Sink: ArchiveSink, @unchecked Sendable {
		private let lock = NSLock()
		private var core: (seq: UInt64, bytes: Data)?
		private var checkpoint: (seq: UInt64, bytes: Data)?

		func persist(seq: UInt64, kind: BlobKind, archive: Data) {
			lock.lock()
			defer { lock.unlock() }
			switch kind {
			case .core: if core == nil || seq > core!.seq { core = (seq, archive) }
			case .checkpoint:
				if checkpoint == nil || seq > checkpoint!.seq {
					checkpoint = (seq, archive)
				}
			}
		}

		func row() -> Row? {
			lock.lock()
			defer { lock.unlock() }
			guard let checkpoint else { return nil }
			return Row(core: core?.bytes, checkpoint: checkpoint.bytes)
		}
	}

	private enum Party {
		case session(TwoMlsPqSession)
		case invitation(TwoMlsPqInvitation)
	}

	private struct Entry {
		var party: Party
		var sink: Sink
	}

	private let directory: URL?
	private var entries: [String: Entry] = [:]
	private var order: [String] = []
	private var frozen: [String: Int] = [:]
	private var rows: [String: Data] = [:]
	private var sendGroupIds: [String: Data] = [:]
	private var frames: [FrameRecord] = []
	private var notes: [String: Data] = [:]
	private var kinds: [String: String] = [:]
	private var step = 0

	init(suite: String, test: String) {
		directory = Self.outputDirectory?.appendingPathComponent(suite)
			.appendingPathComponent(
				test)
	}

	/// A recorder named after `test`, written when the test ends however it ends. Parses the Darwin
	/// `-[Suite test]` form of `XCTestCase.name`.
	static func start(_ test: XCTestCase) -> CorpusRecorder {
		let parts = test.name.dropFirst(2).dropLast().split(separator: " ")
		let recorder = CorpusRecorder(suite: String(parts[0]), test: String(parts[1]))
		test.addTeardownBlock { recorder.finish() }
		return recorder
	}

	var isRecording: Bool { directory != nil }

	/// Registers a party and attaches the sink its rows are read from. Register right after the
	/// party's last unrecorded mutation: the sink starts from a baseline of the current state.
	func session(
		_ name: String, _ session: TwoMlsPqSession, file: StaticString = #filePath,
		line: UInt = #line
	) {
		guard isRecording else { return }
		let sink = Sink()
		do { try session.installSink(sink: sink) } catch {
			return XCTFail(
				"recorder: sink for \(name): \(error)", file: file, line: line)
		}
		entries[name] = Entry(party: .session(session), sink: sink)
		order.append(name)
	}

	func invitation(
		_ name: String, _ invitation: TwoMlsPqInvitation, file: StaticString = #filePath,
		line: UInt = #line
	) {
		guard isRecording else { return }
		let sink = Sink()
		do { try invitation.installSink(sink: sink) } catch {
			return XCTFail(
				"recorder: sink for \(name): \(error)", file: file, line: line)
		}
		entries[name] = Entry(party: .invitation(invitation), sink: sink)
		order.append(name)
	}

	/// Writes `name`'s current state as row `label`, without ending the party's recording.
	func snapshot(
		_ name: String, as label: String, file: StaticString = #filePath, line: UInt = #line
	) {
		guard isRecording else { return }
		guard let entry = entries[name], let row = entry.sink.row() else {
			return XCTFail("recorder: no row for \(name)", file: file, line: line)
		}
		do {
			switch entry.party {
			case .session(let session):
				rows[label] = try JSONEncoder().encode(row)
				kinds[label] = "session"
				sendGroupIds[label] = try session.sendGroupId()?.classical.bytes
			case .invitation:
				rows[label] = try JSONEncoder().encode(
					InvitationRow(bytes: row.checkpoint))
				kinds[label] = "invitation"
			}
		} catch {
			XCTFail("recorder: snapshot \(name): \(error)", file: file, line: line)
		}
	}

	/// Snapshots `name` now. Call immediately before it first consumes a native-produced frame,
	/// or before it is exported and migrated. A second call for the same party is ignored.
	func freeze(_ name: String, file: StaticString = #filePath, line: UInt = #line) {
		guard isRecording, frozen[name] == nil else { return }
		snapshot(name, as: name, file: file, line: line)
		frozen[name] = step
	}

	/// Records a frame `sender` produced for `receiver`. After its sender froze, the sender's
	/// later output is not replayable, so it is dropped: the converted test drives that party
	/// natively from its row instead.
	func frame(
		from sender: String, to receiver: String, api: String, bytes: Data,
		expected: String,
		file: StaticString = #filePath, line: UInt = #line
	) {
		guard isRecording else { return }
		guard frozen[sender] == nil else { return }
		frames.append(
			FrameRecord(
				step: step, sender: sender, receiver: receiver, api: api,
				bytes: bytes,
				expected: expected))
		step += 1
	}

	/// Records an input a converted test needs besides rows and frames, such as a token or group id.
	func note(_ key: String, _ value: Data) {
		guard isRecording else { return }
		notes[key] = value
	}

	/// Freezes every party not yet frozen and writes the capture.
	func finish(file: StaticString = #filePath, line: UInt = #line) {
		guard let directory, !frozen.isEmpty else { return }
		for name in order { freeze(name, file: file, line: line) }
		do {
			try FileManager.default.createDirectory(
				at: directory, withIntermediateDirectories: true)
			let encoder = JSONEncoder()
			encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
			for (name, data) in rows {
				try data.write(to: directory.appendingPathComponent("\(name).json"))
			}
			try encoder.encode(frames).write(
				to: directory.appendingPathComponent("frames.json"))
			try encoder.encode(
				Meta(
					steps: step, freezeStep: frozen, sendGroupId: sendGroupIds,
					bindingContractVersion: bindingContractVersion(),
					notes: notes, kind: kinds)
			).write(to: directory.appendingPathComponent("meta.json"))
		} catch {
			XCTFail(
				"recorder: write \(directory.path): \(error)", file: file,
				line: line)
		}
	}

	private enum RecorderError: Error { case noRow(String) }
}
