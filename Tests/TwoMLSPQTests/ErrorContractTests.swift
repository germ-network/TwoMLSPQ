//
//  ErrorContractTests.swift
//  TwoMLSPQ
//
//  Pins the SessionError contract: the abstract surface throws ONE type; every
//  backend error maps to a stable code with the documented disposition; and the
//  translation is total over every TwoMlsPqError case (a binding bump that
//  adds a case fails compilation in SessionErrorBridge.swift, and this
//  totality test catches a silent remapping of an existing one). The one
//  surface-DEPENDENT case (`Mls`: undecodable state at `.restore`, a retry
//  at `.migrationExport`) is pinned per surface below.
//

import Foundation
import Testing
import TwoMLSPQBinding  // public TwoMlsPqError cases

@testable import TwoMLSPQ  // internal SessionError(pqError:at:) + PQErrorSurface

struct ErrorContractTests {

	// MARK: Code -> Disposition table (a data pin, kept in sync by the totality
	// test below — the compiler forces the mapping in SessionError.swift; this
	// table catches a silent re-disposition)

	@Test func codeDispositionTable() {
		typealias E = SessionError
		let table: [(E.Code, E.Disposition)] = [
			(.decryptionFailed, .retryLater),
			(.staleFrame, .discardFrame),
			(.duplicateWelcome, .discardFrame),
			(.unopenableFrame, .discardFrame),
			(.malformedFrame, .discardFrame),
			(.epochDesync, .reestablish),
			(.duplicateSideBand, .discardFrame),
			(.bindApplyFailed, .retryLater),
			(.bindDischargeFailed, .reestablish),
			(.bindTriggerFailed, .reestablish),
			(.credentialRejected, .approveAndReprocess),
			(.invitationSpent, .discardArtifact),
			(.archiveInvalid, .discardArtifact),
			(.checkpointPending, .retryLater),
			(.identityMismatch, .rejectEstablishment),
			(.pqUnavailable, .rejectEstablishment),
			(.cipherSuiteMismatch, .rejectEstablishment),
			(.invalidKeyPackage, .rejectEstablishment),
			(.apqInfoMismatch, .rejectEstablishment),
			(.appBindingMismatch, .rejectEstablishment),
			(.unexpectedWelcome, .rejectEstablishment),
			(.misroutedFrame, .discardFrame),
			(.sequenceViolation, .callerBug),
			(.sessionNotEstablished, .callerBug),
			(.invalidClientId, .callerBug),
			(.proposalRejected, .callerBug),
			(.unsupportedCipherSuite, .callerBug),
			(.missingWelcome, .callerBug),
			(.sinkAlreadyInstalled, .callerBug),
			(.notImplemented, .callerBug),
			(.bootstrapKpMismatch, .discardFrame),
			(.establishmentEnvelopeRequired, .rejectEstablishment),
			(.establishmentCreatorMismatch, .rejectEstablishment),
			(.establishmentEnvelopeConflict, .callerBug),
			(.internalError, .fatal),
			(.attachmentComponentUnavailable, .discardFrame),
		]
		for (code, disposition) in table {
			#expect(code.disposition == disposition, "\(code) -> \(code.disposition)")
		}
	}

	// MARK: Totality over the TwoMlsPqError cases

	private static let crateCases: [(TwoMlsPqError, SessionError.Code)] = [
		(.Mls, .internalError),
		(.PskBinding, .internalError),
		(.InvalidKeyPackage, .invalidKeyPackage),
		(.MissingWelcome, .missingWelcome),
		(.PqNotAvailable, .pqUnavailable),
		(.SessionNotEstablished, .sessionNotEstablished),
		(.SessionNotReady, .sequenceViolation),
		(.ProposalRejected, .proposalRejected),
		(.DecryptionFailed, .decryptionFailed),
		(.ArchiveInvalid, .archiveInvalid),
		(.DuplicateWelcome, .duplicateWelcome),
		(.InvitationSpent, .invitationSpent),
		(.UnsupportedCipherSuite, .unsupportedCipherSuite),
		(.CipherSuiteMismatch, .cipherSuiteMismatch),
		(.EpochDesync, .epochDesync),
		(.UnexpectedWelcome, .unexpectedWelcome),
		(.InvalidClientId, .invalidClientId),
		(.RemoteIdentityMismatch, .identityMismatch),
		(.CredentialRejected, .credentialRejected),
		(.ApqInfoMismatch, .apqInfoMismatch),
		(.SinkAlreadyInstalled, .sinkAlreadyInstalled),
		(.AppBindingMismatch, .appBindingMismatch),
		(.DuplicateSideBand, .duplicateSideBand),
		(.BindApplyFailed, .bindApplyFailed),
		(.BindDischargeFailed, .bindDischargeFailed),
		(.BootstrapKpMismatch, .bootstrapKpMismatch),
		(.EstablishmentEnvelopeRequired, .establishmentEnvelopeRequired),
		(.EstablishmentCreatorMismatch, .establishmentCreatorMismatch),
		(.EstablishmentEnvelopeConflict, .establishmentEnvelopeConflict),
		(.StaleFrame, .staleFrame),
		(.BindTriggerFailed, .bindTriggerFailed),
		(.AttachmentComponentUnavailable, .attachmentComponentUnavailable),
	]

	/// Every crate case maps at `.restore`, and at `.migrationExport` to the same code
	/// except `Mls`.
	@Test func everyCrateCaseMaps() {
		#expect(Self.crateCases.count == 32)
		for (crate, code) in Self.crateCases {
			let restored = SessionError(pqError: crate, at: .restore)
			#expect(restored.code == code, "\(crate) -> \(restored.code)")
			#expect(restored.underlying is TwoMlsPqError)

			let exported = SessionError(pqError: crate, at: .migrationExport)
			if case .Mls = crate {
				#expect(exported.code == .checkpointPending)
			} else {
				#expect(exported.code == code, "\(crate) -> \(exported.code)")
			}
		}
	}

	/// An export that hits torn state is a retry, not corruption: `Mls` becomes
	/// `.checkpointPending` (keep the artifact, reload and export again), while corrupt
	/// archived state is discarded and an out-of-order export is a caller bug.
	@Test func migrationExportDispositions() {
		let torn = SessionError(pqError: TwoMlsPqError.Mls, at: .migrationExport)
		#expect(torn.code == .checkpointPending)
		#expect(torn.disposition == .retryLater)

		let corrupt = SessionError(
			pqError: TwoMlsPqError.ArchiveInvalid, at: .migrationExport)
		#expect(corrupt.code == .archiveInvalid)
		#expect(corrupt.disposition == .discardArtifact)

		let early = SessionError(
			pqError: TwoMlsPqError.SessionNotReady, at: .migrationExport)
		#expect(early.code == .sequenceViolation)
		#expect(early.disposition == .callerBug)
	}

	/// At `.restore` an `Mls` is state the crate could not decode: not a pending flush.
	@Test func restoreKeepsMlsAsInternal() {
		let e = SessionError(pqError: TwoMlsPqError.Mls, at: .restore)
		#expect(e.code == .internalError)
		#expect(e.disposition == .fatal)
	}

	/// Anything that isn't a TwoMlsPqError falls through to `.internalError`
	/// (this absorbs the fileprivate UniffiInternalError / rustPanic too).
	@Test func unknownErrorsAreInternal() {
		struct Weird: Error {}
		let e = SessionError(pqError: Weird(), at: .restore)
		#expect(e.code == .internalError)
		#expect(e.disposition == .fatal)
	}
}
