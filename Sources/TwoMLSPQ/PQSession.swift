//
//  PQSession.swift
//  TwoMLSPQ
//
//  Created by Mark @ Germ on 6/23/26.
//
//  The archive readers: restore a stored TwoMLSPQ session or invitation row and export its
//  state for `TwoMLSPQMigrate`.
//
//  Nothing here sends, receives or establishes. A row a shipped release stored restores
//  into a handle, the handle exports its state, and `SessionMigrator.mint` /
//  `InvitationMigrator.mintArchive` turn that export into a native archive.
//

import Foundation
import TwoMLSPQBinding
import TwoMLSPQTypes

// MARK: - Binding/binary pairing guard

/// The uniffi Record-shape contract this vendored binding was generated against.
/// Must equal TwoMLSPQ's `BINDING_CONTRACT_VERSION`; update it as part of the
/// binding re-sync ritual (binding + binary from the SAME build).
///
// v35 (GER-2433 C1): the session migration export — the `SessionMigrationExport`
//     record family + `SessionMigrationPqInflight` enum and the new FFI method
//     `TwoMlsPqSession.migrationExport()`. The consumer lives in `TwoMLSPQMigrate`
//     (`SessionMigrator`), mapping onto twomlspq-swift's `SessionMigration.mintArchive`.
//     No wire, API, or error-variant change beyond the new symbols.
// v36: the session migration export admits every reachable deployed session instead of
//     refusing unsettled state, erroring only on corrupt or impossible data. New records
//     carry per-group leaf keys, the rotation candidate, the own-offer window, and
//     deployed-engine flags, appended to `SessionMigrationExport`'s memberwise init. No
//     wire or error-variant change.
// v37: the binding exposes only the archive readers: session and invitation `restore` and
//     `migrationExport`, `sendGroupId`, `decodeCombinerKeyPackage`, `version` and
//     `bindingContractVersion`. No wire, archive or error-variant change.
private let expectedBindingContract: UInt64 = 37

enum TwoMLSPQBindingContract {
	static let verified: Void = {
		let actual = bindingContractVersion()
		precondition(
			actual == expectedBindingContract,
			"""
			TwoMLSPQ binding/binary mismatch: the vendored two_mls_pq.swift expects \
			contract \(expectedBindingContract) but the loaded binary provides \(actual). \
			Re-sync Sources/TwoMLSPQBinding/two_mls_pq.swift and the TwoMLSPQ xcframework \
			from the SAME build.
			"""
		)
	}()
}

// MARK: - Session

/// A restored TwoMLSPQ session row, ready to export.
public struct PQSession {
	let base: TwoMLSPQBinding.TwoMlsPqSession

	init(_ base: TwoMLSPQBinding.TwoMlsPqSession) {
		// A warm-start restore is the likeliest first FFI touch after an app update, so the
		// binding/binary pairing guard runs here, before the first record buffer is read.
		_ = TwoMLSPQBindingContract.verified
		self.base = base
	}

	/// The two stored slots of a session row, as a release's persistence sink wrote them.
	/// `checkpoint` is non-optional: a row without one cannot restore, so the struct states
	/// that at compile time.
	public struct Persisted: Codable, Sendable {
		public var core: Data?
		public var checkpoint: Data

		public init(core: Data?, checkpoint: Data) {
			self.core = core
			self.checkpoint = checkpoint
		}
	}

	/// Restores a stored row. The PQ trees come from the checkpoint, the rest from whichever
	/// slot has the higher sequence number.
	///
	/// - Throws: `SessionError` with `.archiveInvalid` when the row is malformed or its two
	///   slots do not belong together, or `.internalError` on an MLS failure while loading its
	///   groups.
	public init(persisted: Persisted) throws(SessionError) {
		let restored: TwoMlsPqSession
		do {
			restored = try TwoMlsPqSession.restore(
				core: persisted.core.map { TwoMLSPQBinding.Archive(bytes: $0) },
				checkpoint: TwoMLSPQBinding.Archive(bytes: persisted.checkpoint))
		} catch {
			throw SessionError(pqError: error, at: .restore)
		}
		self.init(restored)
	}

	/// The id a stored row is keyed by: this side's own send-group classical id, present from
	/// the row's creation. It is per endpoint, and the initiator's value is also the peer's
	/// receive-group id.
	public var localSessionId: GroupID? {
		base.sendGroupId()?.classical.bytes
	}

	/// Returns this session's complete state for `SessionMigrator.mint`.
	///
	/// The result is plaintext secret material: seal it, and never persist it unsealed.
	/// The export succeeds only under the CryptoKit build.
	///
	/// - Throws: `SessionError` with `.checkpointPending` on an internal MLS failure during
	///   export (the row is kept), or `.archiveInvalid` when the archived state is corrupt.
	public func migrationExport() throws(SessionError) -> SessionMigrationExport {
		do {
			return try base.migrationExport()
		} catch {
			throw SessionError(pqError: error, at: .migrationExport)
		}
	}
}

// MARK: - Invitation

/// A stored invitation row: the bytes a release's invitation wrote. They hold the signing
/// identity and key-package private material, and are the whole row: the invitation has a
/// single slot.
public struct PQInvitationArchive: Codable, Sendable {
	public var bytes: Data

	public init(bytes: Data) {
		self.bytes = bytes
	}
}

/// A restored invitation row, ready to export.
public struct PQInvitation {
	public typealias Persisted = PQInvitationArchive

	let base: TwoMLSPQBinding.TwoMlsPqInvitation

	init(base: TwoMLSPQBinding.TwoMlsPqInvitation) {
		_ = TwoMLSPQBindingContract.verified
		self.base = base
	}

	/// Restores a stored invitation row.
	///
	/// - Throws: `SessionError` with `.archiveInvalid` when the row is malformed.
	public init(persisted: PQInvitationArchive) throws(SessionError) {
		do {
			self.init(base: try TwoMlsPqInvitation.restore(archive: persisted.bytes))
		} catch {
			throw SessionError(pqError: error, at: .restore)
		}
	}

	/// Returns this invitation's complete state for `InvitationMigrator.mintArchive`.
	///
	/// The result is plaintext secret material: seal it, and never persist it unsealed.
	/// The export succeeds only under the CryptoKit build.
	///
	/// - Throws: `SessionError` with `.archiveInvalid` when the archived state is corrupt.
	public func migrationExport() throws(SessionError) -> MigrationExport {
		do {
			return try base.migrationExport()
		} catch {
			throw SessionError(pqError: error, at: .migrationExport)
		}
	}
}
